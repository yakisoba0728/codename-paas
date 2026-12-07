package postgres

import (
	"context"
	"errors"
	"math"
	"time"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

var ErrFenceLost = errors.New("work lease no longer matches")

type completedStep struct{}

func (completedStep) Error() string          { return "work step already completed" }
func (completedStep) DeliveryComplete() bool { return true }

var ErrAlreadyDone = completedStep{}

type leaseDelay string

func (err leaseDelay) Error() string         { return string(err) }
func (leaseDelay) RetryAfter() time.Duration { return time.Second }

const (
	ErrLeaseBusy    leaseDelay = "work step has an active lease"
	ErrWritesLocked leaseDelay = "installation writes are locked"
)

var _ ports.StepLeases = (*Store)(nil)

func (store *Store) Acquire(ctx context.Context, key ports.StepKey) (ports.LeaseFence, error) {
	var fence ports.LeaseFence
	var held bool
	err := store.inWorkerTx(ctx, key.OrganizationID, func(_ pgx.Tx, q *sqlgen.Queries) error {
		value, err := store.acquireStep(ctx, q, key)
		fence = value
		if errors.Is(err, errcode.WORK002) {
			held = true
			return nil
		}
		return err
	})
	if err == nil && held {
		err = errcode.WORK002
	}
	return fence, err
}

func (store *Store) Renew(ctx context.Context, fence ports.LeaseFence) (ports.LeaseFence, error) {
	var renewed ports.LeaseFence
	err := store.inWorkerTx(ctx, fence.Key.OrganizationID, func(_ pgx.Tx, q *sqlgen.Queries) error {
		var err error
		renewed, err = store.renewStep(ctx, q, fence)
		return err
	})
	return renewed, err
}

func (store *Store) Complete(ctx context.Context, fence ports.LeaseFence, receipt ports.StepReceipt) error {
	return store.inWorkerTx(ctx, fence.Key.OrganizationID, func(_ pgx.Tx, q *sqlgen.Queries) error {
		return store.completeLocalStep(ctx, q, fence, receipt)
	})
}

func (tx *tenantTx) bindStep(ctx context.Context, key ports.StepKey) error {
	if tx.store == nil {
		return ErrRowsUnavailable
	}
	if tx.store.QueuePool() == nil || key.OrganizationID != tx.session.Scope().Ref().OrganizationID {
		return ErrTenantScope
	}
	return databaseError("could not bind step installation", tx.queries.BindInstallation(ctx, postgresID(tx.store.installation)))
}

func (tx *tenantTx) Acquire(ctx context.Context, key ports.StepKey) (ports.LeaseFence, error) {
	if err := tx.bindStep(ctx, key); err != nil {
		return ports.LeaseFence{}, err
	}
	return tx.store.acquireStep(ctx, tx.queries, key)
}

func (tx *tenantTx) Renew(ctx context.Context, fence ports.LeaseFence) (ports.LeaseFence, error) {
	if err := tx.bindStep(ctx, fence.Key); err != nil {
		return ports.LeaseFence{}, err
	}
	return tx.store.renewStep(ctx, tx.queries, fence)
}

func (tx *tenantTx) Complete(ctx context.Context, fence ports.LeaseFence, receipt ports.StepReceipt) error {
	if err := tx.bindStep(ctx, fence.Key); err != nil {
		return err
	}
	return tx.store.completeLocalStep(ctx, tx.queries, fence, receipt)
}

func (store *Store) lockOperation(ctx context.Context, q *sqlgen.Queries, key ports.StepKey) (sqlgen.LockStepOperationRow, error) {
	return store.lockOperationMode(ctx, q, key, false)
}

func (store *Store) lockOperationMode(ctx context.Context, q *sqlgen.Queries, key ports.StepKey, report bool) (sqlgen.LockStepOperationRow, error) {
	state, err := store.loadStepOperation(ctx, q, key)
	if err == nil && state.WritesLocked && (!report || !state.ReportsOnly) {
		return state, ErrWritesLocked
	}
	return state, err
}

func (store *Store) loadStepOperation(ctx context.Context, q *sqlgen.Queries, key ports.StepKey) (sqlgen.LockStepOperationRow, error) {
	var state sqlgen.LockStepOperationRow
	if key.OrganizationID == (ports.ID{}) || key.OperationID == (ports.OperationID{}) ||
		key.TrustGeneration == 0 || key.TrustGeneration > math.MaxInt64 || key.Step > math.MaxInt32 {
		return state, errcode.REQ006
	}
	install := postgresID(store.installation)
	if err := q.ShareTrustLock(ctx, install); err != nil {
		return state, databaseError("could not lock installation trust", err)
	}
	state, err := q.LockStepOperation(ctx, sqlgen.LockStepOperationParams{
		OrgID: postgresID(key.OrganizationID), OperationID: postgresID(ports.ID(key.OperationID)), InstallationID: install, TrustGeneration: int64(key.TrustGeneration),
	})
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return state, errcode.AGENT003
	case err != nil:
		return state, databaseError("could not lock operation", err)
	case state.TrustGeneration != int64(key.TrustGeneration):
		return state, errcode.AGENT003
	}
	return state, nil
}

func runnableOperation(state sqlgen.LockStepOperationRow) error {
	switch {
	case state.CancelRequestedAt.Valid || state.FinishedAt.Valid || state.Phase == sqlgen.OperationPhaseCancelling:
		return errcode.WORK003
	case state.Phase == sqlgen.OperationPhaseHeld:
		return errcode.WORK002
	default:
		return nil
	}
}

func stepParams(key ports.StepKey) sqlgen.LockStepParams {
	return sqlgen.LockStepParams{
		OrgID: postgresID(key.OrganizationID), OperationID: postgresID(ports.ID(key.OperationID)), StepNo: signedStepNumber(uint32(key.Step)),
	}
}

func (store *Store) lockStep(ctx context.Context, q *sqlgen.Queries, key ports.StepKey) (sqlgen.LockStepRow, error) {
	step, _, _, err := store.lockStepMode(ctx, q, key, false, false)
	return step, err
}

func (store *Store) lockStepMode(ctx context.Context, q *sqlgen.Queries, key ports.StepKey, receipt, report bool) (sqlgen.LockStepRow, bool, bool, error) {
	state, err := store.lockOperationMode(ctx, q, key, report)
	if err != nil {
		return sqlgen.LockStepRow{}, false, false, err
	}
	return lockStepWithOperation(ctx, q, key, state, receipt, report)
}

func lockStepWithOperation(ctx context.Context, q *sqlgen.Queries, key ports.StepKey,
	state sqlgen.LockStepOperationRow, receipt, report bool) (sqlgen.LockStepRow, bool, bool, error) {
	step, err := q.LockStep(ctx, stepParams(key))
	cancelling := state.Phase == sqlgen.OperationPhaseCancelling && state.CancelRequestedAt.Valid && !state.FinishedAt.Valid
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return step, false, false, errcode.RES001
	case err != nil:
		return step, false, false, databaseError("could not lock work step", err)
	case report && (state.ReportsOnly ||
		(state.Phase == sqlgen.OperationPhaseHeld && state.Reason.String == "result-unknown") ||
		(state.FinishedAt.Valid && (state.Phase == sqlgen.OperationPhaseCancelled || state.Phase == sqlgen.OperationPhasePartiallyApplied))):
		return step, cancelling, state.ReportsOnly || state.FinishedAt.Valid, nil
	case step.CompletedAt.Valid:
		return step, false, false, ErrAlreadyDone
	case cancelling && receipt:
		return step, true, false, nil
	default:
		return step, false, false, runnableOperation(state)
	}
}

// EnsureStep materializes the approved immutable input before the first lease.
func (store *Store) EnsureStep(ctx context.Context, key ports.StepKey, digest ports.Digest, target, agent ports.ID) error {
	if digest == (ports.Digest{}) || agent != (ports.ID{}) && target == (ports.ID{}) {
		return errcode.REQ006
	}
	return store.inWorkerTx(ctx, key.OrganizationID, func(_ pgx.Tx, q *sqlgen.Queries) error {
		state, err := store.lockOperation(ctx, q, key)
		if err != nil {
			return err
		}
		if err := runnableOperation(state); err != nil {
			return err
		}
		params := stepParams(key)
		targetID, agentID := postgresID(target), postgresID(agent)
		if err := q.InsertWorkStep(ctx, sqlgen.InsertWorkStepParams{
			OrgID: params.OrgID, OperationID: params.OperationID, StepNo: params.StepNo,
			Digest: digest[:], TargetID: targetID, AgentID: agentID,
		}); err != nil {
			return databaseError("could not record work step", err)
		}
		step, err := q.LockStep(ctx, params)
		if err != nil {
			return databaseError("could not read work step for comparison", err)
		}
		if ports.Digest(step.WorkDigest) != digest || step.TargetID != targetID || step.AgentID != agentID {
			return errcode.WORK001
		}
		return nil
	})
}

func (store *Store) acquireStep(ctx context.Context, q *sqlgen.Queries, key ports.StepKey) (ports.LeaseFence, error) {
	return store.acquireStepAfter(ctx, q, key, false)
}

// acquireStepAfter leases a step. rejectedOnce admits the single automatic
// attempt after a confirmed Rejected runtime delivery; the signer requires the
// Rejected receipt of the previous attempt before it signs that attempt.
func (store *Store) acquireStepAfter(ctx context.Context, q *sqlgen.Queries, key ports.StepKey, rejectedOnce bool) (ports.LeaseFence, error) {
	if key.HolderID == (ports.ID{}) {
		return ports.LeaseFence{}, errcode.REQ006
	}
	state, err := store.lockOperation(ctx, q, key)
	if err != nil {
		return ports.LeaseFence{}, err
	}
	params := stepParams(key)
	if err := q.LockStepSigning(ctx, sqlgen.LockStepSigningParams(params)); err != nil {
		return ports.LeaseFence{}, databaseError("could not serialize lease with signer", err)
	}
	step, _, _, err := lockStepWithOperation(ctx, q, key, state, false, false)
	if err != nil {
		return ports.LeaseFence{}, err
	}
	fence, err := store.acquireLockedStepAfter(ctx, q, key, step, rejectedOnce)
	if err != nil || state.Phase != sqlgen.OperationPhaseRetryWait || state.FailureClass.String != model.FailureExecutorUnavailable {
		return fence, err
	}
	return fence, settleStep(ctx, q, key, sqlgen.OperationPhaseQueued, "")
}

func (store *Store) acquireLockedStep(ctx context.Context, q *sqlgen.Queries, key ports.StepKey, step sqlgen.LockStepRow) (ports.LeaseFence, error) {
	return store.acquireLockedStepAfter(ctx, q, key, step, false)
}

func (store *Store) acquireLockedStepAfter(ctx context.Context, q *sqlgen.Queries, key ports.StepKey, step sqlgen.LockStepRow,
	rejectedOnce bool) (ports.LeaseFence, error) {
	if key.HolderID == (ports.ID{}) {
		return ports.LeaseFence{}, errcode.REQ006
	}
	if step.LeaseLive {
		return ports.LeaseFence{}, ErrLeaseBusy
	}
	// An envelope may already have caused an effect even if its receipt was lost.
	if step.SignedExists && (!rejectedOnce || step.Attempt != 1) {
		completed, err := q.HasCompletedWorkStep(ctx, sqlgen.HasCompletedWorkStepParams(stepParams(key)))
		if err != nil {
			return ports.LeaseFence{}, databaseError("could not check completed work before leasing", err)
		}
		if completed {
			return ports.LeaseFence{}, ErrAlreadyDone
		}
		retry, err := appliedHeldRetry(ctx, q, key, step.Attempt, work.Digest(step.WorkDigest))
		if err != nil {
			return ports.LeaseFence{}, err
		}
		if retry.Attempt == 0 || retry.Agent != step.AgentID.Bytes || retry.Target != step.TargetID.Bytes {
			if err := settleStep(ctx, q, key, sqlgen.OperationPhaseHeld, "result-unknown"); err != nil {
				return ports.LeaseFence{}, err
			}
			return ports.LeaseFence{}, errcode.WORK002
		}
	}
	row, err := q.AcquireStep(ctx, sqlgen.AcquireStepParams{
		OrgID: postgresID(key.OrganizationID), OperationID: postgresID(ports.ID(key.OperationID)),
		StepNo: signedStepNumber(uint32(key.Step)), HolderID: postgresID(key.HolderID), TtlMicros: float64(store.leaseTTL.Microseconds()),
	})
	if err != nil {
		return ports.LeaseFence{}, databaseError("could not acquire work step", err)
	}
	if row.LeaseFence <= 0 || row.Attempt <= 0 {
		return ports.LeaseFence{}, ErrFenceLost
	}
	return ports.LeaseFence{
		Key: key, Token: work.ResourceFence(row.LeaseFence), Attempt: uint32(row.Attempt),
		ExpiresAt: row.LeaseExpiresAt.Time, WorkDigest: ports.Digest(row.WorkDigest),
	}, nil
}

func sameLease(step sqlgen.LockStepRow, fence ports.LeaseFence) bool {
	return step.LeaseLive && fence.Token > 0 && fence.Token <= math.MaxInt64 &&
		fence.Attempt > 0 && fence.Attempt <= math.MaxInt32 &&
		step.LeaseHolder == postgresID(fence.Key.HolderID) && step.LeaseFence == signedStepGeneration(uint64(fence.Token)) &&
		step.Attempt == signedStepNumber(fence.Attempt) && step.LeaseExpiresAt.Time.Equal(fence.ExpiresAt) &&
		ports.Digest(step.WorkDigest) == fence.WorkDigest
}

func (store *Store) renewStep(ctx context.Context, q *sqlgen.Queries, fence ports.LeaseFence) (ports.LeaseFence, error) {
	key := fence.Key
	step, err := store.lockStep(ctx, q, key)
	if err != nil {
		return ports.LeaseFence{}, err
	}
	if !sameLease(step, fence) {
		return ports.LeaseFence{}, ErrFenceLost
	}
	expiry, err := q.RenewStep(ctx, sqlgen.RenewStepParams{
		OrgID: postgresID(key.OrganizationID), OperationID: postgresID(ports.ID(key.OperationID)),
		StepNo: signedStepNumber(uint32(key.Step)), HolderID: postgresID(key.HolderID), Fence: signedStepGeneration(uint64(fence.Token)),
		Attempt: signedStepNumber(fence.Attempt), Digest: fence.WorkDigest[:], ExpiresAt: pgtype.Timestamptz{Time: fence.ExpiresAt, Valid: true},
		TtlMicros: float64(store.leaseTTL.Microseconds()),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return ports.LeaseFence{}, ErrFenceLost
	}
	if err != nil {
		return ports.LeaseFence{}, databaseError("could not renew work step", err)
	}
	fence.ExpiresAt = expiry.Time
	return fence, nil
}

func (store *Store) completeLocalStep(ctx context.Context, q *sqlgen.Queries, fence ports.LeaseFence, receipt ports.StepReceipt) error {
	step, cancelling, _, err := store.lockStepMode(ctx, q, fence.Key, true, false)
	if err != nil {
		return err
	}
	return finishLocalStep(ctx, q, fence, receipt, step, cancelling)
}

func finishLocalStep(ctx context.Context, q *sqlgen.Queries, fence ports.LeaseFence, receipt ports.StepReceipt, step sqlgen.LockStepRow, cancelling bool) error {
	if step.AgentID.Valid || !sameLease(step, fence) || receipt.WorkDigest != fence.WorkDigest {
		if cancelling {
			return errcode.WORK003
		}
		return ErrFenceLost
	}
	return finishStep(ctx, q, fence, receipt, cancelling)
}

func finishStep(ctx context.Context, q *sqlgen.Queries, fence ports.LeaseFence, receipt ports.StepReceipt, cancelling bool) error {
	key := fence.Key
	outcome := receipt.Result.Outcome
	switch outcome {
	case runtime.OutcomeObserved, runtime.OutcomeUnknown, runtime.OutcomeRejected:
	default:
		return errcode.REQ006
	}
	if err := clearStepLease(ctx, q, fence, outcome == runtime.OutcomeObserved); err != nil {
		return err
	}
	return settleStepResult(ctx, q, key, outcome, cancelling)
}

func settleStepResult(ctx context.Context, q *sqlgen.Queries, key ports.StepKey, outcome runtime.Outcome, cancelling bool) error {
	switch {
	case cancelling:
		return nil
	case outcome == runtime.OutcomeUnknown:
		return settleStep(ctx, q, key, sqlgen.OperationPhaseHeld, "result-unknown")
	case outcome == runtime.OutcomeRejected:
		return settleStep(ctx, q, key, sqlgen.OperationPhaseFailed, "")
	default:
		return nil
	}
}

// ReleaseLocalStep returns a local lease to the queue without recording an effect.
func (store *Store) ReleaseLocalStep(ctx context.Context, fence ports.LeaseFence) error {
	return store.inWorkerTx(ctx, fence.Key.OrganizationID, func(_ pgx.Tx, q *sqlgen.Queries) error {
		step, err := store.lockStep(ctx, q, fence.Key)
		if err != nil {
			return err
		}
		if step.AgentID.Valid || step.IntentExists || !sameLease(step, fence) {
			return ErrFenceLost
		}
		return clearStepLease(ctx, q, fence, false)
	})
}

func clearStepLease(ctx context.Context, q *sqlgen.Queries, fence ports.LeaseFence, finished bool) error {
	key := fence.Key
	count, err := q.FinishStep(ctx, sqlgen.FinishStepParams{
		OrgID: postgresID(key.OrganizationID), OperationID: postgresID(ports.ID(key.OperationID)),
		StepNo: signedStepNumber(uint32(key.Step)), HolderID: postgresID(key.HolderID), Fence: signedStepGeneration(uint64(fence.Token)), Attempt: signedStepNumber(fence.Attempt),
		Digest: fence.WorkDigest[:], ExpiresAt: pgtype.Timestamptz{Time: fence.ExpiresAt, Valid: true},
		Finished: finished,
	})
	if err != nil {
		return databaseError("could not record work result", err)
	}
	if count != 1 {
		return ErrFenceLost
	}
	return nil
}

func settleStep(ctx context.Context, q *sqlgen.Queries, key ports.StepKey, phase sqlgen.OperationPhase, reason string) error {
	return databaseError("could not settle work operation", q.SettleStepOperation(ctx, sqlgen.SettleStepOperationParams{
		OrgID: postgresID(key.OrganizationID), OperationID: postgresID(ports.ID(key.OperationID)),
		Phase: phase, Reason: pgtype.Text{String: reason, Valid: reason != ""},
	}))
}

const executorWaitLimit = 8

func (store *Store) RecordExecutorWait(ctx context.Context, notice ports.DispatchNotice) (time.Duration, error) {
	key := ports.StepKey{OrganizationID: notice.OrganizationID, OperationID: notice.OperationID,
		Step: notice.Step, TrustGeneration: notice.TrustGeneration}
	var delay time.Duration
	err := store.inWorkerTx(ctx, key.OrganizationID, func(_ pgx.Tx, q *sqlgen.Queries) error {
		current, err := store.lockOperation(ctx, q, key)
		if err != nil {
			return err
		}
		if runnableOperation(current) != nil {
			return nil
		}
		if current.FailureClass.String == model.FailureExecutorUnavailable && current.RetryAt.Valid {
			if delay = time.Until(current.RetryAt.Time); delay > 0 {
				return nil
			}
			delay = 0
		}
		if current.ExecutorWaitCount >= executorWaitLimit {
			return finishExecutorWait(ctx, q, key)
		}
		delay = min(time.Minute<<min(current.ExecutorWaitCount, 4), 15*time.Minute)
		if err := q.IncrementExecutorWait(ctx, sqlgen.IncrementExecutorWaitParams{
			OrgID: postgresID(key.OrganizationID), OperationID: postgresID(ports.ID(key.OperationID)),
		}); err != nil {
			return databaseError("could not count executor wait", err)
		}
		return recordEdgeExecutionStatus(ctx, q, key, model.FailureExecutorUnavailable, delay)
	})
	return delay, err
}

// An operation that may have caused an effect stays open for an operator;
// only one that no executor ever took fails as unstarted.
func finishExecutorWait(ctx context.Context, q *sqlgen.Queries, key ports.StepKey) error {
	inFlight, err := q.ExecutorWaitInFlight(ctx, sqlgen.ExecutorWaitInFlightParams{
		OrgID: postgresID(key.OrganizationID), OperationID: postgresID(ports.ID(key.OperationID)),
	})
	if err != nil {
		return databaseError("could not check effects of waiting work", err)
	}
	if inFlight {
		return settleStep(ctx, q, key, sqlgen.OperationPhaseHeld, "result-unknown")
	}
	return recordEdgeExecutionStatus(ctx, q, key, model.FailureExecutorUnavailable, 0)
}

func recordEdgeExecutionStatus(ctx context.Context, q *sqlgen.Queries, key ports.StepKey, class string, delay time.Duration) error {
	phase := sqlgen.OperationPhaseFailed
	var retry pgtype.Timestamptz
	if delay > 0 {
		phase = sqlgen.OperationPhaseRetryWait
		retry = timestamp(time.Now().Add(delay))
	}
	return databaseError("could not record edge execution status", q.RecordEdgeExecutionStatus(ctx, sqlgen.RecordEdgeExecutionStatusParams{
		OrgID: postgresID(key.OrganizationID), OperationID: postgresID(ports.ID(key.OperationID)), Phase: phase,
		FailureClass: pgtype.Text{String: class, Valid: true}, RetryAt: retry,
	}))
}

// Negative values never match the PostgreSQL constraints on steps and fences.
func signedStepNumber(number uint32) int32 {
	if number > math.MaxInt32 {
		return -1
	}
	return int32(number)
}

func signedStepGeneration(generation uint64) int64 {
	if generation > math.MaxInt64 {
		return -1
	}
	return int64(generation)
}

func unsignedStepNumber(value int32) uint32 {
	if value < 0 {
		return 0
	}
	return uint32(value)
}
