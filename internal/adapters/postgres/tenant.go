package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/codename-dev/codename/internal/domain/plans/deploy"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
)

const rollbackBudget = 5 * time.Second

var (
	ErrTenantScope = errors.New("invalid postgres tenant scope")
	ErrTxMode      = errors.New("invalid postgres transaction mode")
	ErrTxCallback  = errors.New("postgres transaction callback is required")
	ErrNotFound    = errors.New("postgres row not found in scope")
)

type session struct {
	scope ports.TenantScope
	trace ports.RequestID
}

func (s session) Scope() ports.TenantScope     { return s.scope }
func (s session) PrincipalID() ports.SubjectID { return s.scope.Subject().ID() }

func (s session) TraceID() ports.RequestID { return s.trace }

type tenantTx struct {
	renewalReceipt           *ports.ReceiptLookup
	session                  session
	queries                  *sqlgen.Queries
	raw                      pgx.Tx
	store                    *Store
	pendingPlan              model.ChangePlan
	stagedReview             storedDeployment
	stagedHeld               *deploymentHold
	stagedTransitionAdoption *transitionAdoptionPlan
	transitionAdoptionMFA    ports.StepUpReceipt
	deploymentIntent         deploymentIntent
	rollbackBase             work.Generation
	restartReview            deploy.RestartReview
	restartGenerations       map[work.ID]work.Generation
	hierarchyReview          *hierarchyReview
	fleetReview              *fleetReview
	applyingPlan             bool
	backupConfigBase         *work.Generation
	backupConfigDiff         *ports.PlanDifferenceRecord
	supplyDiff               *ports.PlanDifferenceRecord
	configurationReview      *configurationReview
	backupJobInput           []byte
	backupJobBase            work.Generation
}

var _ ports.TenantTx = (*tenantTx)(nil)

// InTenantTx binds organization and principal scope before invoking fn on the same connection.
func (store *Store) InTenantTx(ctx context.Context, scope ports.TenantScope, mode ports.TxMode, fn func(context.Context, ports.TenantTx) error) error {
	if !scope.Valid() {
		return ErrTenantScope
	}
	options, err := transactionOptions(mode)
	if err != nil {
		return err
	}
	return store.inScopedTx(ctx, scope, options, mode == ports.Revocation, fn)
}

func (store *Store) inScopedTx(ctx context.Context, scope ports.TenantScope, options pgx.TxOptions, revocation bool, fn func(context.Context, ports.TenantTx) error) error {
	if fn == nil {
		return ErrTxCallback
	}

	return store.inTx(ctx, options, func(tx pgx.Tx) error {
		queries := sqlgen.New(tx.Conn()).WithTx(tx)
		binding := sqlgen.BindTenantScopeParams{
			OrgID:          postgresID(scope.Ref().OrganizationID),
			SubjectID:      postgresID(ports.ID(scope.Subject().ID())),
			InstallationID: postgresID(scope.Ref().InstallationID),
		}
		if err := queries.BindTenantScope(ctx, binding); err != nil {
			return databaseError("could not bind tenant scope", err)
		}
		if store.role == API && options.AccessMode == pgx.ReadWrite {
			if err := lockTenantWrites(ctx, queries, scope.Ref(), revocation); err != nil {
				return err
			}
		}
		trace := ports.RequestIDFromContext(ctx)
		bound := &tenantTx{session: session{scope: scope, trace: trace}, queries: queries, raw: tx, store: store}
		if err := fn(ctx, bound); err != nil {
			return err
		}
		if bound.pendingPlan != (model.ChangePlan{}) {
			return errors.New("plan metadata must be written in the same transaction")
		}
		return nil
	})
}

// lockTenantWrites checks the upgrade write hold, which a revocation skips, and
// serializes organization mutations before identity or resource row locks.
func lockTenantWrites(ctx context.Context, queries *sqlgen.Queries, ref model.ScopeRef, revocation bool) error {
	if !revocation {
		if err := requireUpgradeWrites(ctx, queries, ref.InstallationID); err != nil {
			return err
		}
	}
	if err := queries.LockPlanKey(ctx, "api-tenant/"+ref.OrganizationID.String()); err != nil {
		return databaseError("could not lock tenant mutations", err)
	}
	return nil
}

func (store *Store) inTx(ctx context.Context, options pgx.TxOptions, fn func(pgx.Tx) error) (result error) {
	conn, err := store.pool.Acquire(ctx)
	if err != nil {
		return databaseError("could not acquire postgres connection", err)
	}
	defer conn.Release()

	tx, err := conn.BeginTx(ctx, options)
	if err != nil {
		return databaseError("could not begin postgres transaction", err)
	}
	defer func() {
		if err := rollback(ctx, conn, tx); err != nil {
			result = errors.Join(result, err)
		}
	}()

	if store.role == API && ports.IsAIStopRequest(ctx) {
		if _, err := tx.Exec(ctx, `SELECT set_config('lock_timeout', '5s', true), set_config('statement_timeout', '7s', true)`); err != nil {
			return databaseError("could not set AI stop lock budget", err)
		}
	}

	if err := fn(tx); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return databaseError("could not confirm postgres commit", err)
	}
	return nil
}

func rollback(ctx context.Context, conn *pgxpool.Conn, tx pgx.Tx) error {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackBudget)
	defer cancel()
	if err := tx.Rollback(cleanup); err != nil && !errors.Is(err, pgx.ErrTxClosed) {
		// A connection with unknown transaction state must never return to the pool.
		detached := conn.Hijack()
		return errors.Join(databaseError("could not roll back postgres transaction", err),
			databaseError("could not close discarded postgres connection", detached.Close(cleanup)))
	}
	return nil
}

func postgresIDs(input []pgtype.UUID) []ports.ID {
	ids := make([]ports.ID, 0, len(input))
	for _, id := range input {
		ids = append(ids, id.Bytes)
	}
	return ids
}

func postgresID(id ports.ID) pgtype.UUID {
	return pgtype.UUID{Bytes: id, Valid: id != (ports.ID{})}
}

func transactionOptions(mode ports.TxMode) (pgx.TxOptions, error) {
	switch mode {
	case ports.ReadOnly:
		return pgx.TxOptions{AccessMode: pgx.ReadOnly}, nil
	case ports.ReadWrite, ports.Revocation:
		return pgx.TxOptions{AccessMode: pgx.ReadWrite, IsoLevel: pgx.ReadCommitted}, nil
	default:
		return pgx.TxOptions{}, ErrTxMode
	}
}

func (tx *tenantTx) Session() ports.RLSSession { return tx.session }

func (tx *tenantTx) Organizations() ports.OrganizationRows { return tx }
func (tx *tenantTx) Projects() ports.ProjectRows           { return tx }

func (tx *tenantTx) OrganizationName(ctx context.Context) (string, error) {
	name, err := tx.queries.GetOrganizationName(ctx, postgresID(tx.session.scope.Ref().OrganizationID))
	return name, rowError("could not read organization", err)
}

func (tx *tenantTx) ProjectName(ctx context.Context, id ports.ID) (string, error) {
	ref := tx.session.scope.Ref()
	if id == (ports.ID{}) {
		return "", ErrTenantScope
	}
	if ref.ProjectID != (ports.ID{}) && ref.ProjectID != id {
		return "", ErrNotFound
	}
	name, err := tx.queries.GetProjectName(ctx, sqlgen.GetProjectNameParams{OrgID: postgresID(ref.OrganizationID), ProjectID: postgresID(id)})
	return name, rowError("could not read project", err)
}

func rowError(operation string, err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	return databaseError(operation, err)
}

type operationError struct {
	operation string
	cause     error
}

func (err *operationError) Error() string { return err.operation }
func (err *operationError) Unwrap() error { return err.cause }

func databaseError(operation string, cause error) error {
	if cause == nil {
		return nil
	}
	err := &operationError{operation: operation, cause: cause}
	var pgErr *pgconn.PgError
	if errors.As(cause, &pgErr) && pgErr.Code == "23514" && pgErr.Message == "manifest is reserved for collection" {
		return errors.Join(errcode.RegistryCollectionInProgress, err)
	}
	if errors.Is(cause, context.DeadlineExceeded) || (pgErr != nil && (pgErr.Code == "55P03" || pgErr.Code == "57014")) {
		return errors.Join(errcode.PLATFORM002, err)
	}
	return err
}

func apiTenantTx(tx ports.TenantTx, ref model.ScopeRef) (*tenantTx, error) {
	db, ok := tx.(*tenantTx)
	if !ok || db.store == nil || db.store.role != API || ref != db.session.scope.Ref() {
		return nil, ErrTenantScope
	}
	return db, nil
}
