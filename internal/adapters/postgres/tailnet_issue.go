package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

const tailnetWait = 11 * time.Minute

type tailnetIssueWait time.Duration

func (tailnetIssueWait) Error() string                  { return "unconfirmed tailnet key is awaiting expiry" }
func (wait tailnetIssueWait) RetryAfter() time.Duration { return time.Duration(wait) }

type tailnetIssueAttempt struct {
	store *Store
	scope ports.TenantScope
	step  ports.ApprovedStepRef
}

// Begin commits the issue marker before any outbound call. A prior marker
// surviving a worker interruption is treated as an unconfirmed mint.
func (a tailnetIssueAttempt) Begin(ctx context.Context) error {
	return a.update(ctx, true, false)
}

// Failed retains the marker for any failure that might have minted a key.
func (a tailnetIssueAttempt) Failed(ctx context.Context, uncertain bool) error {
	return a.update(ctx, false, uncertain)
}

func (a tailnetIssueAttempt) update(ctx context.Context, begin, uncertain bool) error {
	var wait time.Duration
	err := a.store.InTenantTx(ctx, a.scope, ports.ReadWrite, func(ctx context.Context, transaction ports.TenantTx) error {
		tx := transaction.(*tenantTx)
		approved, err := tx.approvedMaterial(ctx, a.step, true)
		if err != nil {
			return err
		}
		if approved.Version.Purpose != "tailnet-join" {
			return errcode.SECRET001
		}
		wait, err = changeTailnetIssue(ctx, tx.raw, a.step, begin, uncertain)
		return err
	})
	if err == nil && wait > 0 {
		return tailnetIssueWait(wait)
	}
	return err
}

func changeTailnetIssue(ctx context.Context, tx pgx.Tx, step ports.ApprovedStepRef, begin, uncertain bool) (time.Duration, error) {
	key := step.Key
	org, op, number := postgresID(key.OrganizationID), postgresID(ports.ID(key.OperationID)), signedStepNumber(uint32(key.Step))
	var started pgtype.Timestamptz
	var now time.Time
	err := tx.QueryRow(ctx, `SELECT tailnet_issue_started_at, clock_timestamp() FROM operation_steps
WHERE org_id = $1 AND operation_id = $2 AND step_no = $3 FOR UPDATE`, org, op, number).Scan(&started, &now)
	if err != nil {
		return 0, databaseError("could not lock tailnet issue attempt", err)
	}
	// A pre-migration attempt may have called Tailscale without a marker.
	// Wait once from the first observation of that legacy attempt.
	legacy := begin && !started.Valid && step.Fence.Attempt > 1
	if legacy {
		started = pgtype.Timestamptz{Time: now, Valid: true}
		if err := recordTailnetIssue(ctx, tx, key, now); err != nil {
			return 0, err
		}
	}
	until := started.Time.Add(tailnetWait)
	if started.Valid && until.After(now) && (begin || uncertain) {
		_, err := tx.Exec(ctx, `UPDATE operations SET phase = 'Held', reason = 'result-unknown', retry_at = $3
WHERE org_id = $1 AND id = $2`, org, op, until)
		return until.Sub(now), databaseError("could not hold unconfirmed tailnet issue", err)
	}
	if !begin {
		// Keep a record that the attempt was confirmed safe to retry.
		now = time.Unix(0, 0)
	}
	return 0, recordTailnetIssue(ctx, tx, key, now)
}

func recordTailnetIssue(ctx context.Context, tx pgx.Tx, key ports.StepKey, startedAt time.Time) error {
	_, err := tx.Exec(ctx, `UPDATE operation_steps SET tailnet_issue_started_at = $4
WHERE org_id = $1 AND operation_id = $2 AND step_no = $3`, postgresID(key.OrganizationID), postgresID(ports.ID(key.OperationID)),
		signedStepNumber(uint32(key.Step)), startedAt)
	return databaseError("could not record tailnet issue attempt", err)
}

// resumeTailnetIssue only resumes holds set by an outstanding issue marker,
// leaving manual holds and all other operation phases alone.
func resumeTailnetIssue(ctx context.Context, tx pgx.Tx, key ports.StepKey) error {
	org, op := postgresID(key.OrganizationID), postgresID(ports.ID(key.OperationID))
	var until, now time.Time
	err := tx.QueryRow(ctx, `SELECT o.retry_at, clock_timestamp()
FROM operations o JOIN operation_steps s ON (s.org_id, s.operation_id) = (o.org_id, o.id)
WHERE o.org_id = $1 AND o.id = $2 AND s.step_no = $3 AND o.trust_generation = $4
  AND o.action = 'planServerAdd' AND o.phase = 'Held' AND o.reason = 'result-unknown'
  AND o.finished_at IS NULL AND o.cancel_requested_at IS NULL
  AND o.retry_at = s.tailnet_issue_started_at + make_interval(secs => $5)
FOR UPDATE OF o`, org, op, signedStepNumber(uint32(key.Step)), signedStepGeneration(uint64(key.TrustGeneration)),
		tailnetWait.Seconds()).Scan(&until, &now)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return nil
	case err != nil:
		return databaseError("could not read pending tailnet issue", err)
	case until.After(now):
		return tailnetIssueWait(until.Sub(now))
	}
	_, err = tx.Exec(ctx, `UPDATE operations SET phase = 'Prepare', reason = NULL, retry_at = NULL
WHERE org_id = $1 AND id = $2`, org, op)
	return databaseError("could not resume held tailnet issue", err)
}
