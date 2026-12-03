//go:build integration

package queue_test

import (
	"context"
	"errors"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/queue"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
)

const referenceDDL = `
CREATE TABLE codename_queue.delivery (
	org_id uuid NOT NULL,
	outbox_id uuid NOT NULL,
	operation_id uuid NOT NULL,
	step_no integer NOT NULL,
	trust_generation bigint NOT NULL,
	visible_at timestamptz NOT NULL DEFAULT clock_timestamp(),
	state text NOT NULL DEFAULT 'available',
	attempt integer NOT NULL DEFAULT 0,
	PRIMARY KEY (org_id, outbox_id)
);
ALTER TABLE codename_queue.delivery ENABLE ROW LEVEL SECURITY;
ALTER TABLE codename_queue.delivery FORCE ROW LEVEL SECURITY;
CREATE POLICY delivery ON codename_queue.delivery TO codename_worker
	USING (current_setting('app.queue_installation_id',true) = '00000000-0000-4000-8000-000000000001');
GRANT USAGE ON SCHEMA codename_queue TO codename_worker;
GRANT SELECT, INSERT, UPDATE, DELETE ON codename_queue.delivery TO codename_worker;
`

type reference struct {
	pool   *pgxpool.Pool
	binder ports.TxBinder
}

var _ ports.Dispatcher = reference{}

func referenceEnqueue(ctx context.Context, tx pgx.Tx, n ports.DispatchNotice) error {
	_, err := tx.Exec(ctx, `
		INSERT INTO codename_queue.delivery (org_id, outbox_id, operation_id, step_no, trust_generation)
		VALUES ($1,$2,$3,$4,$5) ON CONFLICT (org_id, outbox_id) DO NOTHING`,
		n.OrganizationID.String(), n.OutboxID.String(), ports.ID(n.OperationID).String(), int32(n.Step), int64(n.TrustGeneration))
	return err
}

func (d reference) Dispatch(ctx context.Context, ref ports.DispatchRef) error {
	return queue.Publish(ctx, d.binder, ref)
}

func (d reference) Consume(ctx context.Context, handler ports.DispatchHandler) error {
	poll := time.NewTicker(50 * time.Millisecond)
	defer poll.Stop()
	for ctx.Err() == nil {
		worked, err := d.consume(ctx, handler)
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			return err
		}
		if !worked {
			select {
			case <-poll.C:
			case <-ctx.Done():
			}
		}
	}
	return nil
}

func (d reference) consume(ctx context.Context, handler ports.DispatchHandler) (bool, error) {
	var org, outbox, operation pgtype.UUID
	var step uint32
	var generation uint64
	var attempt int
	err := d.pool.QueryRow(ctx, `
		WITH due AS (
			SELECT org_id, outbox_id FROM codename_queue.delivery
			WHERE state IN ('available','retryable','running') AND visible_at <= clock_timestamp()
			ORDER BY visible_at, org_id, outbox_id LIMIT 1 FOR UPDATE SKIP LOCKED
		)
		UPDATE codename_queue.delivery AS q
		SET state='running', attempt=q.attempt+1, visible_at=clock_timestamp()+interval '5 seconds'
		FROM due WHERE (q.org_id,q.outbox_id)=(due.org_id,due.outbox_id)
		RETURNING q.org_id,q.outbox_id,q.operation_id,q.step_no,q.trust_generation,q.attempt`).
		Scan(&org, &outbox, &operation, &step, &generation, &attempt)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	job, cancel := context.WithTimeout(ctx, 4*time.Second)
	err = handler(job, notice(org.Bytes, outbox.Bytes, operation.Bytes, step, generation))
	cancel()
	state := "retryable"
	delay := time.Second
	switch {
	case err == nil, errors.Is(err, postgres.ErrAlreadyDone), errors.Is(err, errcode.WORK002):
		state = "completed"
	case errors.Is(err, errcode.WORK003), errors.Is(err, errcode.AGENT003), errors.Is(err, errcode.RES001):
		state = "cancelled"
	}
	_, err = d.pool.Exec(ctx, `UPDATE codename_queue.delivery
		SET state=$4, visible_at=clock_timestamp()+$5::double precision * interval '1 second'
		WHERE org_id=$1 AND outbox_id=$2 AND attempt=$3 AND state='running' AND visible_at>clock_timestamp()`,
		ports.ID(org.Bytes).String(), ports.ID(outbox.Bytes).String(), attempt, state, delay.Seconds())
	return true, err
}
