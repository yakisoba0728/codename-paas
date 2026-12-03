package postgres

import (
	"context"
	"errors"
	"io"
	"math"
	"net"
	"strings"
	"time"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const DefaultLeaseTTL = 30 * time.Second

// OpenWorker binds River connections to the configured installation for their lifetime.
func OpenWorker(ctx context.Context, dsn string, installation ports.ID, maxConns int32, leaseTTL time.Duration) (*Store, error) {
	if installation == (ports.ID{}) || leaseTTL < time.Microsecond {
		return nil, ErrPoolConfiguration
	}
	return open(ctx, dsn, Worker, maxConns, installation, leaseTTL)
}

// QueuePool is for worker composition. Tenant callbacks only receive row ports.
func (store *Store) QueuePool() *pgxpool.Pool {
	if store.role != Worker || store.installation == (ports.ID{}) {
		return nil
	}
	return store.pool
}

func (tx *tenantTx) InsertNotice(ctx context.Context, notice ports.DispatchNotice) error {
	if tx.store == nil {
		return ErrRowsUnavailable
	}
	org := notice.OrganizationID
	if tx.store.role != API || org != tx.session.Scope().Ref().OrganizationID ||
		notice.OutboxID == (ports.ID{}) || notice.OperationID == (ports.OperationID{}) ||
		notice.Step > math.MaxInt32 || notice.TrustGeneration == 0 || notice.TrustGeneration > math.MaxInt64 {
		return ErrTenantScope
	}
	count, err := tx.queries.InsertStepNotice(ctx, sqlgen.InsertStepNoticeParams{
		OrgID: postgresID(org), OutboxID: postgresID(notice.OutboxID), OperationID: postgresID(ports.ID(notice.OperationID)),
		StepNo: int32(notice.Step), TrustGeneration: int64(notice.TrustGeneration),
	})
	if err != nil {
		return databaseError("could not record outbox notice", err)
	}
	if count != 1 {
		return ErrNotFound
	}
	if err := tx.queries.BindTenantInstallation(ctx, postgresID(org)); err != nil {
		return databaseError("could not bind dispatch installation", err)
	}
	return databaseError("could not schedule outbox scan", tx.queries.ScheduleDispatchOrg(ctx, postgresID(org)))
}

type DispatchBinder struct {
	store   *Store
	enqueue func(context.Context, pgx.Tx, ports.DispatchNotice) error
}

var _ ports.TxBinder = (*DispatchBinder)(nil)

func (store *Store) DispatchBinder(enqueue func(context.Context, pgx.Tx, ports.DispatchNotice) error) ports.TxBinder {
	return &DispatchBinder{store: store, enqueue: enqueue}
}

var errDispatchOrder = errors.New("dispatch requires lock, enqueue and publish in order")

func (b *DispatchBinder) WithDispatchTx(ctx context.Context, ref ports.DispatchRef, run func(context.Context, ports.DispatchTx) error) error {
	if b.enqueue == nil || run == nil {
		return ErrTxCallback
	}
	if ref.OutboxID == (ports.ID{}) {
		return ErrTenantScope
	}
	return b.store.inWorkerTx(ctx, ref.OrganizationID, func(tx pgx.Tx, q *sqlgen.Queries) error {
		delivery := &dispatchTx{tx: tx, queries: q, ref: ref, enqueue: b.enqueue}
		if err := run(ctx, delivery); err != nil {
			return err
		}
		if delivery.enqueued && !delivery.published {
			return errDispatchOrder
		}
		return delivery.enqueueErr
	})
}

type dispatchTx struct {
	tx         pgx.Tx
	queries    *sqlgen.Queries
	ref        ports.DispatchRef
	enqueue    func(context.Context, pgx.Tx, ports.DispatchNotice) error
	locked     ports.DispatchNotice
	enqueued   bool
	enqueueErr error
	published  bool
}

func (d *dispatchTx) LockPending(ctx context.Context) (ports.DispatchNotice, error) {
	if d.locked != (ports.DispatchNotice{}) {
		return d.locked, nil
	}
	row, err := d.queries.LockPendingNotice(ctx, sqlgen.LockPendingNoticeParams{
		OrgID: postgresID(d.ref.OrganizationID), OutboxID: postgresID(d.ref.OutboxID),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return ports.DispatchNotice{}, nil
	}
	if err != nil {
		return ports.DispatchNotice{}, databaseError("could not lock outbox notice", err)
	}
	if !row.OperationID.Valid || row.StepNo < 0 || row.TrustGeneration <= 0 {
		return ports.DispatchNotice{}, errDispatchOrder
	}
	d.locked = ports.DispatchNotice{
		DispatchRef: d.ref, BackupJob: row.BackupJob, ProviderJob: row.ProviderJob, OperationID: row.OperationID.Bytes,
		Step: work.StepNumber(row.StepNo), TrustGeneration: work.Generation(row.TrustGeneration),
	}
	return d.locked, nil
}

func (d *dispatchTx) Enqueue(ctx context.Context, notice ports.DispatchNotice) error {
	if d.locked == (ports.DispatchNotice{}) || notice != d.locked || d.enqueued {
		return errDispatchOrder
	}
	d.enqueued = true
	d.enqueueErr = d.enqueue(ctx, d.tx, notice)
	return d.enqueueErr
}

func (d *dispatchTx) MarkPublished(ctx context.Context) error {
	if !d.enqueued || d.enqueueErr != nil || d.published {
		return errDispatchOrder
	}
	count, err := d.queries.PublishNotice(ctx, sqlgen.PublishNoticeParams{
		OrgID: postgresID(d.ref.OrganizationID), OutboxID: postgresID(d.ref.OutboxID),
	})
	if err != nil {
		return databaseError("could not publish outbox notice", err)
	}
	if count != 1 {
		return errDispatchOrder
	}
	d.published = true
	return nil
}

func (store *Store) inWorkerTx(ctx context.Context, org ports.ID, run func(pgx.Tx, *sqlgen.Queries) error) error {
	if store.QueuePool() == nil || org == (ports.ID{}) {
		return ErrTenantScope
	}
	return store.inTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		q := sqlgen.New(tx)
		if err := q.BindWorkerScope(ctx, sqlgen.BindWorkerScopeParams{
			OrgID: postgresID(org), InstallationID: postgresID(store.installation),
		}); err != nil {
			return databaseError("could not bind worker scope", err)
		}
		return run(tx, q)
	})
}

// NextDispatchBatch advances a due organization's cursor before delivery, so a crashed
// scanner can delay another scan by at most the configured interval.
func (store *Store) NextDispatchBatch(ctx context.Context, interval time.Duration) (ports.ID, []ports.DispatchRef, error) {
	if store.QueuePool() == nil || interval <= 0 {
		return ports.ID{}, nil, ErrTenantScope
	}
	var organization ports.ID
	var batch []ports.DispatchRef
	err := store.inTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		q := sqlgen.New(tx)
		if err := q.BindInstallation(ctx, postgresID(store.installation)); err != nil {
			return databaseError("could not bind dispatch installation", err)
		}
		org, err := q.TakeDispatchOrg(ctx, interval.Seconds())
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return databaseError("could not claim dispatch organization", err)
		}
		if err := q.BindWorkerScope(ctx, sqlgen.BindWorkerScopeParams{OrgID: org, InstallationID: postgresID(store.installation)}); err != nil {
			return databaseError("could not bind dispatch organization", err)
		}
		organization = org.Bytes
		rows, err := q.PendingStepNotices(ctx, org)
		if err != nil {
			return databaseError("could not list pending notices", err)
		}
		batch = make([]ports.DispatchRef, 0, len(rows))
		for _, row := range rows {
			batch = append(batch, ports.DispatchRef{OrganizationID: org.Bytes, OutboxID: row.Bytes})
		}
		return nil
	})
	if err != nil {
		return ports.ID{}, nil, err
	}
	return organization, batch, nil
}

// TemporaryConnectionError identifies transport failures and PostgreSQL shutdown states.
func TemporaryConnectionError(err error) bool {
	var network *net.OpError
	var postgresErr *pgconn.PgError
	if errors.As(err, &postgresErr) {
		return strings.HasPrefix(postgresErr.Code, "08") || postgresErr.Code == "57P01" ||
			postgresErr.Code == "57P02" || postgresErr.Code == "57P03" || postgresErr.Code == "53300"
	}
	return errors.As(err, &network) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, context.DeadlineExceeded) || pgconn.SafeToRetry(err)
}

// RetryableScanError identifies failures that can be retried after the organization cursor advances.
func RetryableScanError(err error) bool {
	var delay interface{ RetryAfter() time.Duration }
	if errors.As(err, &delay) || TemporaryConnectionError(err) {
		return true
	}
	var postgresErr *pgconn.PgError
	if !errors.As(err, &postgresErr) {
		return false
	}
	switch postgresErr.Code {
	case "40001", "40P01", "55P03":
		return true
	default:
		return false
	}
}
