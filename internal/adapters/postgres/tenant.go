package postgres

import (
	"context"
	"errors"
	"strings"
	"time"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/jackc/pgx/v5"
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

// TenantScope carries organization and principal identifiers from verified authorization.
type TenantScope struct {
	OrgID     string
	SubjectID string
	RequestID string
}

// TxMode selects the PostgreSQL transaction access mode.
type TxMode uint8

const (
	ReadOnly TxMode = iota + 1
	ReadWrite
)

// RLSSession identifies the scope bound to a database transaction.
type RLSSession interface {
	Scope() TenantScope
	PrincipalID() string
	TraceID() string
}

// TenantTx exposes scoped reads for the lifetime of the transaction callback.
type TenantTx interface {
	Session() RLSSession
	OrganizationName(context.Context) (string, error)
	ProjectName(context.Context, string) (string, error)
}

type session struct {
	scope TenantScope
	orgID pgtype.UUID
}

func (s session) Scope() TenantScope  { return s.scope }
func (s session) PrincipalID() string { return s.scope.SubjectID }
func (s session) TraceID() string     { return s.scope.RequestID }

type tenantTx struct {
	session session
	queries *sqlgen.Queries
}

var _ TenantTx = (*tenantTx)(nil)

// InTenantTx binds organization and principal scope before invoking fn on the same connection.
func (store *Store) InTenantTx(ctx context.Context, scope TenantScope, mode TxMode, fn func(context.Context, TenantTx) error) error {
	orgID, err := parseID(scope.OrgID)
	if err != nil {
		return ErrTenantScope
	}
	subjectID, err := parseID(scope.SubjectID)
	if err != nil {
		return ErrTenantScope
	}
	options, err := mode.options()
	if err != nil {
		return err
	}
	if fn == nil {
		return ErrTxCallback
	}

	scope.OrgID, scope.SubjectID = orgID.String(), subjectID.String()
	return store.inTx(ctx, options, func(tx pgx.Tx) error {
		queries := sqlgen.New(tx.Conn()).WithTx(tx)
		if err := queries.SetTenantScope(ctx, sqlgen.SetTenantScopeParams{OrgID: orgID, SubjectID: subjectID}); err != nil {
			return databaseError("could not bind tenant scope", err)
		}
		return fn(ctx, &tenantTx{session: session{scope: scope, orgID: orgID}, queries: queries})
	})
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

func parseID(value string) (pgtype.UUID, error) {
	var id pgtype.UUID
	if err := id.Scan(value); err != nil || id.Bytes == ([16]byte{}) || !strings.EqualFold(value, id.String()) {
		return pgtype.UUID{}, ErrTenantScope
	}
	return id, nil
}

func (mode TxMode) options() (pgx.TxOptions, error) {
	switch mode {
	case ReadOnly:
		return pgx.TxOptions{AccessMode: pgx.ReadOnly}, nil
	case ReadWrite:
		return pgx.TxOptions{AccessMode: pgx.ReadWrite}, nil
	default:
		return pgx.TxOptions{}, ErrTxMode
	}
}

func (tx *tenantTx) Session() RLSSession { return tx.session }

func (tx *tenantTx) OrganizationName(ctx context.Context) (string, error) {
	name, err := tx.queries.GetOrganizationName(ctx, tx.session.orgID)
	return name, rowError("could not read organization", err)
}

func (tx *tenantTx) ProjectName(ctx context.Context, projectID string) (string, error) {
	id, err := parseID(projectID)
	if err != nil {
		return "", err
	}
	name, err := tx.queries.GetProjectName(ctx, sqlgen.GetProjectNameParams{OrgID: tx.session.orgID, ProjectID: id})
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
	return &operationError{operation: operation, cause: cause}
}
