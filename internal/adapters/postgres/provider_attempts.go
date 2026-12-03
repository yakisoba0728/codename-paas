package postgres

import (
	"context"
	"errors"
	"strconv"
	"time"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/jackc/pgx/v5"
)

const providerAttemptType = "example.codename.provider-material.attempt-started"

func (tx *tenantTx) beginMaterialAttempt(ctx context.Context, material *ports.ApprovedProviderMaterial) error {
	key, fence := material.Step.Key, material.Step.Fence
	step, err := tx.queries.LockStep(ctx, stepParams(key))
	if err != nil || step.TargetID.Valid || step.AgentID.Valid || !sameLease(step, fence) {
		return errors.Join(errcode.SECRET001, databaseError("could not fence provider material attempt", err))
	}
	now, started, previous, err := readMaterialAttempt(ctx, tx.raw, key, material.Version.VersionID)
	if err != nil {
		return err
	}
	if !started.IsZero() {
		at := providerRetryAt(material.Version.Purpose, started)
		if !now.Before(material.ExpiresAt) || at.IsZero() || !at.Before(material.ExpiresAt) {
			return ports.ProviderMaterialConflict{}
		}
		if now.Before(at) || previous >= signedStepNumber(fence.Attempt) {
			return ports.ProviderMaterialRetry{At: at}
		}
		material.Reissued = true
	}
	if !now.Before(material.ExpiresAt) {
		return errcode.SECRET001
	}
	eventID, err := (id.Random{}).New()
	if err != nil {
		return err
	}
	_, err = tx.raw.Exec(ctx, `INSERT INTO domain_events (org_id,id,event_type,source,occurred_at,payload)
		VALUES ($1,$2,$3,'worker',$4,jsonb_build_object('operation',$5::text,'trustGeneration',$6::text,
			'step',$7::text,'version',$8::text,'attempt',$9::integer))`, tx.org(), postgresID(eventID),
		providerAttemptType, now, work.ID(key.OperationID).String(), strconv.FormatUint(uint64(key.TrustGeneration), 10), strconv.FormatUint(uint64(key.Step), 10),
		material.Version.VersionID.String(), signedStepNumber(fence.Attempt))
	if err != nil {
		return databaseError("could not record provider material attempt start", err)
	}
	material.AttemptStartedAt = now
	return nil
}

func readMaterialAttempt(ctx context.Context, tx pgx.Tx, key ports.StepKey, version ports.ID) (time.Time, time.Time, int32, error) {
	var now time.Time
	var started *time.Time
	var attempt int32
	err := tx.QueryRow(ctx, `SELECT clock_timestamp(), e.occurred_at, COALESCE((e.payload->>'attempt')::integer,0)
		FROM (VALUES (1)) AS frame(n) LEFT JOIN LATERAL (
			SELECT occurred_at,payload FROM domain_events WHERE org_id=$1 AND event_type=$2 AND source='worker'
				AND payload->>'operation'=$3 AND payload->>'trustGeneration'=$4 AND payload->>'step'=$5 AND payload->>'version'=$6
			ORDER BY (payload->>'attempt')::integer DESC LIMIT 1
		) e ON true`, postgresID(key.OrganizationID), providerAttemptType, work.ID(key.OperationID).String(),
		strconv.FormatUint(uint64(key.TrustGeneration), 10), strconv.FormatUint(uint64(key.Step), 10), version.String()).Scan(&now, &started, &attempt)
	if err != nil {
		return time.Time{}, time.Time{}, 0, databaseError("could not check provider material attempt", err)
	}
	var at time.Time
	if started != nil {
		at = *started
	}
	return now, at, attempt, nil
}

func providerRetryAt(purpose ports.SecretPurpose, started time.Time) time.Time {
	switch purpose {
	case "connector":
		return started
	case "tailnet-join":
		return started.Add(11 * time.Minute)
	default:
		return time.Time{}
	}
}

func (store *Store) HoldProviderRetry(ctx context.Context, fence ports.LeaseFence, retry ports.ProviderMaterialRetry) error {
	return store.inWorkerTx(ctx, fence.Key.OrganizationID, func(tx pgx.Tx, q *sqlgen.Queries) error {
		if err := store.completeLocalStep(ctx, q, fence, ports.StepReceipt{
			WorkDigest: fence.WorkDigest, Result: runtime.Receipt{Outcome: runtime.OutcomeUnknown},
		}); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE operations SET retry_at=$3 WHERE org_id=$1 AND id=$2 AND phase='Held'
			AND reason='result-unknown' AND action IN ('planServerAdd','planTunnelConnect','planTunnelRotate')`,
			postgresID(fence.Key.OrganizationID), postgresID(work.ID(fence.Key.OperationID)), retry.At)
		return databaseError("could not schedule provider retry", err)
	})
}

func (store *Store) AcquireProviderStep(ctx context.Context, key ports.StepKey) (ports.LeaseFence, error) {
	var fence ports.LeaseFence
	err := store.inWorkerTx(ctx, key.OrganizationID, func(tx pgx.Tx, q *sqlgen.Queries) error {
		state, err := store.lockOperation(ctx, q, key)
		if err != nil {
			return err
		}
		if state.Phase == sqlgen.OperationPhaseHeld {
			if err := resumeProviderStep(ctx, tx, key); err != nil {
				return err
			}
		}
		fence, err = store.acquireStep(ctx, q, key)
		return err
	})
	return fence, err
}

func resumeProviderStep(ctx context.Context, tx pgx.Tx, key ports.StepKey) error {
	org, operation := postgresID(key.OrganizationID), postgresID(work.ID(key.OperationID))
	var retryAt time.Time
	var ready bool
	err := tx.QueryRow(ctx, `SELECT retry_at, retry_at<=clock_timestamp() FROM operations
		WHERE org_id=$1 AND id=$2 AND action IN ('planServerAdd','planTunnelConnect','planTunnelRotate')
		AND phase='Held' AND reason='result-unknown' AND retry_at IS NOT NULL AND cancel_requested_at IS NULL`,
		org, operation).Scan(&retryAt, &ready)
	if errors.Is(err, pgx.ErrNoRows) {
		return errcode.WORK002
	}
	if err != nil {
		return databaseError("could not check provider retry deadline", err)
	}
	if !ready {
		return ports.ProviderMaterialRetry{At: retryAt}
	}
	_, err = tx.Exec(ctx, `UPDATE operations SET phase='Queued', reason=NULL, retry_at=NULL WHERE org_id=$1 AND id=$2`, org, operation)
	return databaseError("could not resume approved provider operation", err)
}
