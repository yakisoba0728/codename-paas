package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	providerpolicy "github.com/codename-dev/codename/internal/domain/providers"
	"github.com/codename-dev/codename/internal/domain/recovery"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/jackc/pgx/v5"
)

const (
	providerAttemptType = "example.codename.provider-material.attempt-started"
	providerUnsentType  = "example.codename.provider-material.attempt-unsent"
)

func (tx *tenantTx) beginMaterialAttempt(ctx context.Context, material *ports.ApprovedProviderMaterial, recovering bool) error {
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
		at := providerRetryAt(material.Version.Purpose, started, uint32(previous))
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
	startedAt, err := markProviderAttempt(ctx, tx.queries, key)
	if err != nil {
		return err
	}
	material.AttemptStartedAt = startedAt
	return tx.writeMaterialAttemptEvent(ctx, *material, providerAttemptType, recovering)
}

func (tx *tenantTx) writeMaterialAttemptEvent(ctx context.Context, material ports.ApprovedProviderMaterial, eventType string, recovering bool) error {
	key, fence := material.Step.Key, material.Step.Fence
	var account *string
	if recovering {
		reference := work.ID(material.Account).String()
		account = &reference
	}
	eventID, err := (id.Random{}).New()
	if err != nil {
		return err
	}
	_, err = tx.raw.Exec(ctx, `INSERT INTO domain_events (org_id,id,event_type,source,occurred_at,payload)
		VALUES ($1,$2,$3,'worker',$4,jsonb_build_object('operation',$5::text,'trustGeneration',$6::text,
			'step',$7::text,'version',$8::text,'attempt',$9::integer) ||
		jsonb_strip_nulls(jsonb_build_object('recoveryAccount',$10::text,'secret',$11::text)))`, tx.org(), postgresID(eventID),
		eventType, material.AttemptStartedAt, work.ID(key.OperationID).String(), strconv.FormatUint(uint64(key.TrustGeneration), 10), strconv.FormatUint(uint64(key.Step), 10),
		material.Version.VersionID.String(), signedStepNumber(fence.Attempt), account, material.Version.SecretID.String())
	if err != nil {
		return databaseError("could not record provider material attempt start", err)
	}
	return nil
}

func readMaterialAttempt(ctx context.Context, tx pgx.Tx, key ports.StepKey, version ports.ID) (time.Time, time.Time, int32, error) {
	var now time.Time
	var started *time.Time
	var attempt int32
	err := tx.QueryRow(ctx, `SELECT clock_timestamp(), COALESCE(e.occurred_at, s.provider_attempt_started_at, s.tailnet_issue_started_at),
			COALESCE((e.payload->>'attempt')::integer,s.provider_attempt,0)
		FROM operation_steps s LEFT JOIN LATERAL (
			SELECT e.occurred_at,e.payload FROM domain_events e WHERE e.org_id=$1 AND e.event_type=$2 AND e.source='worker'
				AND NOT EXISTS (SELECT FROM domain_events u WHERE u.org_id=e.org_id AND u.event_type=$9 AND u.source=e.source AND u.payload=e.payload)
				AND e.payload->>'operation'=$3 AND payload->>'trustGeneration'=$4 AND payload->>'step'=$5 AND payload->>'version'=$6
			ORDER BY (payload->>'attempt')::integer DESC LIMIT 1
		) e ON true WHERE s.org_id=$1 AND s.operation_id=$7 AND s.step_no=$8`, postgresID(key.OrganizationID), providerAttemptType, work.ID(key.OperationID).String(),
		strconv.FormatUint(uint64(key.TrustGeneration), 10), strconv.FormatUint(uint64(key.Step), 10), version.String(), postgresID(work.ID(key.OperationID)), key.Step, providerUnsentType).Scan(&now, &started, &attempt)
	if err != nil {
		return time.Time{}, time.Time{}, 0, databaseError("could not check provider material attempt", err)
	}
	var at time.Time
	if started != nil {
		at = *started
	}
	return now, at, attempt, nil
}

func (store *Store) closeUnsentMaterialAttempt(ctx context.Context, scope ports.TenantScope, material ports.ApprovedProviderMaterial, recovering bool) error {
	lease := material.Step.Fence
	return store.inWorkerTx(ctx, lease.Key.OrganizationID, func(raw pgx.Tx, q *sqlgen.Queries) error {
		if err := clearUnsentProviderAttempt(ctx, q, lease); err != nil {
			return err
		}
		tx := tenantTx{raw: raw, session: session{scope: scope}}
		return tx.writeMaterialAttemptEvent(ctx, material, providerUnsentType, recovering)
	})
}

func providerRetryAt(purpose ports.SecretPurpose, started time.Time, attempt uint32) time.Time {
	switch purpose {
	case "connector":
		if attempt >= providerpolicy.MaxConnectorAttempts {
			return time.Time{}
		}
		return started.Add(providerpolicy.ConnectorRetryDelay(attempt))
	case "tailnet-join":
		return started.Add(11 * time.Minute)
	default:
		return time.Time{}
	}
}

func (store *Store) HoldProviderRetry(ctx context.Context, fence ports.LeaseFence, retry ports.ProviderMaterialRetry) error {
	return store.inWorkerTx(ctx, fence.Key.OrganizationID, func(tx pgx.Tx, q *sqlgen.Queries) error {
		if err := store.completeProviderStep(ctx, tx, q, fence, ports.StepReceipt{
			WorkDigest: fence.WorkDigest, Result: runtime.Receipt{Outcome: runtime.OutcomeUnknown},
		}); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE operations SET retry_at=$3 WHERE org_id=$1 AND id=$2 AND phase='Held'
			AND reason='result-unknown' AND action IN ('planServerAdd','planTunnelConnect','planTunnelRotate','recovery-provider-reissue')`,
			postgresID(fence.Key.OrganizationID), postgresID(work.ID(fence.Key.OperationID)), retry.At)
		return databaseError("could not schedule provider retry", err)
	})
}

func (store *Store) AcquireProviderStep(ctx context.Context, key ports.StepKey) (ports.LeaseFence, error) {
	var fence ports.LeaseFence
	err := store.inWorkerTx(ctx, key.OrganizationID, func(tx pgx.Tx, q *sqlgen.Queries) error {
		state, _, err := store.lockProviderOperation(ctx, tx, q, key, false)
		if err != nil {
			return err
		}
		if state.Phase == sqlgen.OperationPhaseHeld {
			if err := resumeProviderStep(ctx, tx, key); err != nil {
				return err
			}
			state.Phase = sqlgen.OperationPhaseQueued
		}
		step, _, _, err := lockStepWithOperation(ctx, q, key, state, false, false)
		if err != nil {
			return err
		}
		fence, err = store.acquireLockedStep(ctx, q, key, step)
		return err
	})
	return fence, err
}

func resumeProviderStep(ctx context.Context, tx pgx.Tx, key ports.StepKey) error {
	org, operation := postgresID(key.OrganizationID), postgresID(work.ID(key.OperationID))
	var retryAt time.Time
	var ready bool
	err := tx.QueryRow(ctx, `SELECT retry_at, retry_at<=clock_timestamp() FROM operations
		WHERE org_id=$1 AND id=$2 AND action IN ('planServerAdd','planTunnelConnect','planTunnelRotate','recovery-provider-reissue')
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

func (store *Store) lockProviderOperation(ctx context.Context, tx pgx.Tx, q *sqlgen.Queries,
	key ports.StepKey, settling bool) (sqlgen.LockStepOperationRow, bool, error) {
	state, err := store.loadStepOperation(ctx, q, key)
	if err != nil || !state.WritesLocked && !settling {
		return state, false, err
	}
	var action string
	var input []byte
	err = tx.QueryRow(ctx, recoveryProviderLeaseSQL, postgresID(key.OrganizationID), postgresID(work.ID(key.OperationID)),
		postgresID(store.installation), key.TrustGeneration).Scan(&action, &input)
	if errors.Is(err, pgx.ErrNoRows) {
		if state.WritesLocked {
			return state, false, ErrWritesLocked
		}
		return state, false, nil
	}
	if err != nil {
		return state, false, databaseError("could not load recovery provider lease", err)
	}
	var binding ProviderMaterialBinding
	if action != string(recovery.ReissueProvider) || json.Unmarshal(input, &binding) != nil || !binding.matches(key, action) {
		return state, false, ErrWritesLocked
	}
	job := recoveryProviderJob(store.installation, key.TrustGeneration, key.OrganizationID, binding.Account)
	if settling {
		return state, true, checkRecordedRecoveryMaterial(ctx, tx, job, binding.Version)
	}
	return state, true, checkRecoveryJob(ctx, tx, job)
}

const recoveryProviderLeaseSQL = `SELECT o.action,p.typed_input->'providerMaterial' FROM operations o
JOIN change_plans p ON (p.org_id,p.id,p.plan_digest)=(o.org_id,o.plan_id,o.plan_digest)
JOIN organizations org ON org.id=o.org_id
WHERE o.org_id=$1 AND o.id=$2 AND org.installation_id=$3 AND o.trust_generation=$4
  AND o.action='recovery-provider-reissue' AND p.action=o.action AND p.phase='Applied'
  AND p.trust_generation=o.trust_generation AND o.policy_generation=org.policy_generation
  AND o.scope_kind='organization' AND o.authority='managed' AND p.actor_kind='human' AND p.actor_id=o.actor_id
  AND EXISTS (SELECT FROM memberships m WHERE m.org_id=o.org_id AND m.user_id=o.actor_id AND m.revoked_at IS NULL AND m.role='admin')`

func (store *Store) CompleteProviderStep(ctx context.Context, fence ports.LeaseFence, receipt ports.StepReceipt) error {
	return store.inWorkerTx(ctx, fence.Key.OrganizationID, func(tx pgx.Tx, q *sqlgen.Queries) error {
		return store.completeProviderStep(ctx, tx, q, fence, receipt)
	})
}

func (store *Store) completeProviderStep(ctx context.Context, tx pgx.Tx, q *sqlgen.Queries, fence ports.LeaseFence,
	receipt ports.StepReceipt) error {
	state, recoveryJob, err := store.lockProviderOperation(ctx, tx, q, fence.Key, receipt.Result.Outcome == runtime.OutcomeObserved)
	if err != nil {
		return err
	}
	step, cancelling, _, err := lockStepWithOperation(ctx, q, fence.Key, state, true, false)
	if err != nil {
		return err
	}
	if err := finishLocalStep(ctx, q, fence, receipt, step, cancelling); err != nil {
		return err
	}
	if recoveryJob && !cancelling && receipt.Result.Outcome == runtime.OutcomeObserved {
		return settleStep(ctx, q, fence.Key, sqlgen.OperationPhaseSucceeded, "")
	}
	return nil
}

// A committed intake can be settled after the operator advances the phase. No
// provider call is authorized by this read, and excluded targets cannot use it.
func checkRecordedRecoveryMaterial(ctx context.Context, tx pgx.Tx, job recovery.Job, version ports.SecretVersionRef) error {
	var allowed bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM recovery_targets t JOIN recovery_states r ON r.installation_id=t.installation_id
		JOIN secret_versions v ON v.org_id=t.org_id WHERE t.installation_id=$1 AND t.target_kind='provider'
		AND t.org_id=$2 AND t.target_id=$3 AND t.excluded_at IS NULL AND r.trust_generation=$4
		AND r.stage IN ('awaiting-providers','awaiting-unlock','unlocked')
		AND v.secret_id=$5 AND v.id=$6 AND v.purpose=$7 AND v.revoked_at IS NULL)`,
		postgresID(job.Installation), postgresID(job.Target.Organization), postgresID(job.Target.ID), job.Generation,
		postgresID(version.SecretID), postgresID(version.VersionID), version.Purpose).Scan(&allowed)
	if err != nil || !allowed {
		return errors.Join(recovery.ErrRestore, err)
	}
	return nil
}
