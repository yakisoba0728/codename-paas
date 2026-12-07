package postgres

import (
	"context"
	"errors"
	"log/slog"
	"math"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

// MaxReceiptFrame is the largest frame the receipt inbox holds (receipt_inbox.frame).
const MaxReceiptFrame = 262144

func (store *Store) InsertReceipt(ctx context.Context, org ports.ID, frame []byte) error {
	if store.role != Gateway || org == (ports.ID{}) || len(frame) == 0 || len(frame) > MaxReceiptFrame {
		return ErrTenantScope
	}
	return store.inTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		q := sqlgen.New(tx)
		if err := q.SetTenantScope(ctx, sqlgen.SetTenantScopeParams{OrgID: postgresID(org)}); err != nil {
			return databaseError("could not bind receipt organization", err)
		}
		return databaseError("could not insert receipt frame", q.InsertReceiptFrame(ctx, sqlgen.InsertReceiptFrameParams{
			OrgID: postgresID(org), Frame: frame,
		}))
	})
}

func (store *Store) WithReceipt(ctx context.Context, scope ports.TenantScope, process func(context.Context, ports.TenantTx, []byte) error) (bool, error) {
	if process == nil {
		return false, ErrTxCallback
	}
	if store.QueuePool() == nil || scope.Ref().InstallationID != store.installation {
		return false, ErrTenantScope
	}
	org := scope.Ref().OrganizationID
	var processed bool
	var duplicate runtime.InventoryRejection
	err := store.InTenantTx(ctx, scope, ports.ReadWrite, func(ctx context.Context, scoped ports.TenantTx) error {
		// InTenantTx already bound scope.Ref().InstallationID, which equals store.installation here.
		tx := scoped.(*tenantTx)
		q := tx.queries
		row, err := q.LockReceiptFrame(ctx, postgresID(org))
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return databaseError("could not lock receipt frame", err)
		}
		processErr := tx.processInboxFrame(ctx, row.Frame, process)
		duplicate, err = finishInboxFrame(ctx, q, org, row.ID, processErr)
		processed = err == nil
		return err
	})
	if err == nil && duplicate.Reason != 0 {
		slog.WarnContext(ctx, "Kubernetes inventory rejection audit deduplicated",
			"organization_id", org.String(), "agent_id", duplicate.Agent.String(), "reason", duplicate.Reason.String(), "count", 1)
	}
	return processed && err == nil, err
}

// PruneReceiptInbox removes one batch of expired raw frames in a separate organization transaction.
func (store *Store) PruneReceiptInbox(ctx context.Context, org ports.ID) (int64, error) {
	var removed int64
	err := store.inWorkerTx(ctx, org, func(_ pgx.Tx, q *sqlgen.Queries) error {
		var err error
		removed, err = q.DeleteExpiredReceiptFrames(ctx, postgresID(org))
		return databaseError("could not prune receipt inbox", err)
	})
	if err != nil {
		return 0, err
	}
	return removed, nil
}

// The savepoint rolls back a rejected frame's writes and clears any failed
// statement before the outer transaction records its denial and retires it.
func (tx *tenantTx) processInboxFrame(ctx context.Context, frame []byte, process func(context.Context, ports.TenantTx, []byte) error) error {
	savepoint, err := tx.raw.Begin(ctx)
	if err != nil {
		return databaseError("could not begin receipt savepoint", err)
	}
	scoped := *tx
	scoped.raw, scoped.queries = savepoint, tx.queries.WithTx(savepoint)
	processErr := process(ctx, &scoped, frame)
	if processErr == nil {
		processErr = scoped.recheckRenewalReceipt(ctx)
	}
	if processErr == nil {
		return databaseError("could not release receipt savepoint", savepoint.Commit(ctx))
	}
	if err := savepoint.Rollback(ctx); err != nil {
		return databaseError("could not roll back receipt savepoint", err)
	}
	return processErr
}

func finishInboxFrame(ctx context.Context, q *sqlgen.Queries, org ports.ID, inbox pgtype.UUID, processErr error) (runtime.InventoryRejection, error) {
	var duplicate runtime.InventoryRejection
	if processErr != nil {
		var err error
		duplicate, err = auditRejectedInboxFrame(ctx, q, org, inbox, processErr)
		if err != nil {
			return duplicate, err
		}
	}
	count, err := q.MarkReceiptProcessed(ctx, sqlgen.MarkReceiptProcessedParams{OrgID: postgresID(org), InboxID: inbox})
	if err != nil {
		return duplicate, databaseError("could not mark receipt processed", err)
	}
	if count != 1 {
		return duplicate, ErrNotFound
	}
	return duplicate, nil
}

func invalidReceiptData(err error) bool {
	var postgresErr *pgconn.PgError
	if !errors.As(err, &postgresErr) {
		return false
	}
	if postgresErr.Code == "23505" && postgresErr.ConstraintName == "work_receipts_one_completion" {
		return true
	}
	switch postgresErr.Code {
	case "22001", "22003", "22021", "22P02", "23514":
		return true
	default:
		return false
	}
}

func auditRejectedInboxFrame(ctx context.Context, q *sqlgen.Queries, org ports.ID, inbox pgtype.UUID, processErr error) (runtime.InventoryRejection, error) {
	var inventory runtime.InventoryRejection
	if errors.As(processErr, &inventory) {
		source := "worker"
		if inventory.Gateway {
			source = "gateway"
		}
		count, err := q.AuditRejectedInventory(ctx, sqlgen.AuditRejectedInventoryParams{
			OrgID: postgresID(org), InboxID: inbox, AgentID: postgresID(inventory.Agent), Reason: inventory.Reason.String(),
			Source: source, Suppressed: int64(inventory.Suppressed),
		})
		if err == nil && count == 0 {
			return inventory, nil
		}
		return runtime.InventoryRejection{}, databaseError("could not audit rejected inventory", err)
	}
	if !errors.Is(processErr, errcode.AGENT003) {
		return runtime.InventoryRejection{}, processErr
	}
	return runtime.InventoryRejection{}, databaseError("could not audit rejected receipt", q.AuditRejectedReceipt(ctx, sqlgen.AuditRejectedReceiptParams{
		OrgID: postgresID(org), InboxID: inbox,
	}))
}

// RecordNodeReceipt consumes evidence returned by the worker verifier and checks it
// against the live operation, assigned signed intent, and session in the same transaction.
func (tx *tenantTx) RecordNodeReceipt(ctx context.Context, fence ports.LeaseFence, receipt ports.StepReceipt,
	report ports.VerifiedReport, targetID ports.ID, phase string, envelopeSequence, counter uint64, keyID string, signingBytes, signature []byte) error {
	key := fence.Key
	org := tx.session.Scope().Ref().OrganizationID
	if !validNodeReceipt(org, fence, receipt, report, targetID, phase, envelopeSequence, counter, keyID, signingBytes, signature) {
		return errcode.AGENT003
	}
	params := sqlgen.RecordVerifiedReceiptParams{
		OrgID: postgresID(org), OperationID: postgresID(ports.ID(key.OperationID)), StepNo: signedStepNumber(uint32(key.Step)),
		Attempt: signedStepNumber(fence.Attempt), Fence: signedStepGeneration(uint64(fence.Token)), Digest: fence.WorkDigest[:],
		TrustGeneration: signedStepGeneration(uint64(key.TrustGeneration)), AgentID: postgresID(report.Session.AgentID),
		EnrollmentGeneration: signedStepGeneration(uint64(report.Session.EnrollmentGeneration)), SessionID: postgresID(report.Session.SessionID),
		TargetID: postgresID(targetID), EnvelopeSequence: signedStepGeneration(envelopeSequence),
		ResourceID: postgresID(receipt.Result.Resource.ID), ResourceFence: signedStepGeneration(uint64(receipt.Result.Resource.Fence)),
		Phase: phase, ObservedGeneration: observedReceiptGeneration(receipt.Result),
		ResultCode:    nodeReceiptCode(receipt.Result.Code),
		ReportCounter: signedStepGeneration(counter), ContentDigest: report.Digest[:], SigningBytes: signingBytes, KeyID: keyID, Signature: signature,
	}
	return tx.recordNodeReceipt(ctx, fence, receipt, params)
}

func validNodeReceipt(org ports.ID, fence ports.LeaseFence, receipt ports.StepReceipt, report ports.VerifiedReport,
	targetID ports.ID, phase string, envelopeSequence, counter uint64, keyID string, signingBytes, signature []byte) bool {
	key := fence.Key
	return org == key.OrganizationID && report.Session.TrustGeneration == key.TrustGeneration &&
		report.Session.EnrollmentGeneration > 0 && report.Session.EnrollmentGeneration <= math.MaxInt64 &&
		report.Sequence > 0 && targetID != (ports.ID{}) && envelopeSequence > 0 && envelopeSequence <= math.MaxInt64 &&
		counter > 0 && counter <= math.MaxInt64 && report.Digest != (ports.Digest{}) &&
		receipt.WorkDigest == fence.WorkDigest && receipt.Result.Resource.Generation <= math.MaxInt64 &&
		receipt.Result.Resource.Fence <= math.MaxInt64 && len(signature) == 64 &&
		len(signingBytes) > 0 && len(signingBytes) <= 262144 && keyID != "" &&
		receiptMatchesOutcome(phase, receipt.Result.Outcome)
}

func (tx *tenantTx) recordNodeReceipt(ctx context.Context, fence ports.LeaseFence, receipt ports.StepReceipt,
	params sqlgen.RecordVerifiedReceiptParams) error {
	key := fence.Key
	release, rolloutErr := tx.lockRolloutReceipt(ctx, key)
	if rolloutErr != nil {
		return rolloutErr
	}
	state, err := tx.store.lockOperationMode(ctx, tx.queries, key, true)
	if err != nil {
		return err
	}
	step, cancelling, reportOnly, err := lockStepWithOperation(ctx, tx.queries, key, state, true, true)
	if err != nil && !errors.Is(err, ErrAlreadyDone) && !errors.Is(err, errcode.WORK002) && !errors.Is(err, errcode.WORK003) {
		return err
	}
	duplicate, lookupErr := tx.duplicateNodeReceipt(ctx, params)
	if lookupErr != nil || duplicate {
		return lookupErr
	}
	if persistErr := tx.persistNodeReceipt(ctx, params); persistErr != nil {
		return persistErr
	}
	if err != nil || reportOnly || step.CompletedAt.Valid || params.Phase == "Accepted" {
		return nil
	}
	return tx.settleRecordedNodeReceipt(ctx, release, state, step, fence, receipt, params, cancelling)
}

func (tx *tenantTx) settleRecordedNodeReceipt(ctx context.Context, release *rolloutReceipt, state sqlgen.LockStepOperationRow,
	step sqlgen.LockStepRow, fence ports.LeaseFence, receipt ports.StepReceipt, params sqlgen.RecordVerifiedReceiptParams, cancelling bool) error {
	if ports.Digest(step.WorkDigest) != fence.WorkDigest || step.AgentID != params.AgentID || step.TargetID != params.TargetID {
		return nil
	}
	current := step.Attempt == params.Attempt && step.LeaseFence == params.Fence
	held := state.Phase == sqlgen.OperationPhaseHeld && state.Reason.String == "result-unknown"
	if !current {
		if params.Phase != "Completed" || params.Attempt >= step.Attempt || params.Fence >= step.LeaseFence {
			return nil
		}
		fence.Attempt, fence.Token, fence.ExpiresAt = unsignedStepNumber(step.Attempt), work.ResourceFence(unsignedCounter(step.LeaseFence)), step.LeaseExpiresAt.Time
	} else if held && params.Phase == "ResultUnknown" {
		return nil
	} else if !held && !cancelling && !step.LeaseLive && params.Phase != "Completed" {
		builder, err := tx.checkLateBuilderReceipt(ctx, fence, params.Phase)
		if err != nil || !builder {
			return err
		}
	}
	return tx.settleNodeReceipt(ctx, release, state, fence, receipt, params, held, cancelling, !current || !step.LeaseLive)
}

func (tx *tenantTx) duplicateNodeReceipt(ctx context.Context, params sqlgen.RecordVerifiedReceiptParams) (bool, error) {
	committed, err := tx.queries.FindCommittedReceipt(ctx, sqlgen.FindCommittedReceiptParams{
		OrgID: params.OrgID, OperationID: params.OperationID, StepNo: params.StepNo,
		EnvelopeSequence: params.EnvelopeSequence, Phase: params.Phase,
	})
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return false, nil
	case err != nil:
		return false, databaseError("could not check committed receipt", err)
	case ports.Digest(committed) != ports.Digest(params.ContentDigest):
		return false, errcode.AGENT003
	default:
		return true, nil
	}
}

func (tx *tenantTx) checkLateBuilderReceipt(ctx context.Context, fence ports.LeaseFence, phase string) (bool, error) {
	if phase != "Rejected" {
		return false, nil
	}
	action, err := tx.builderReceiptAction(ctx, fence.Key, fence.Attempt)
	return action != "", err
}

func (tx *tenantTx) persistNodeReceipt(ctx context.Context, params sqlgen.RecordVerifiedReceiptParams) error {
	count, err := tx.queries.RecordVerifiedReceipt(ctx, params)
	switch {
	case invalidReceiptData(err), err == nil && count == 0:
		return errcode.AGENT003
	default:
		return databaseError("could not persist verified receipt", err)
	}
}

func (tx *tenantTx) settleNodeReceipt(ctx context.Context, release *rolloutReceipt, state sqlgen.LockStepOperationRow,
	fence ports.LeaseFence, receipt ports.StepReceipt, params sqlgen.RecordVerifiedReceiptParams, held, cancelling, late bool) error {
	key := fence.Key
	if held {
		confirmed, err := tx.canConfirmHeldResult(ctx, key)
		if err != nil || !confirmed {
			return err
		}
		cancelling = state.CancelRequestedAt.Valid
		if release == nil || cancelling {
			if err := settleStep(ctx, tx.queries, key, confirmedStepPhase(key.Step, cancelling), ""); err != nil {
				return err
			}
		}
	}
	var err error
	if !cancelling && release != nil {
		err = release.finish(ctx, tx, fence, receipt, params.TargetID.Bytes, params.AgentID.Bytes)
	} else {
		err = tx.finishNodeReceipt(ctx, key, fence, receipt, cancelling)
	}
	if err != nil || !held && (!late || params.Phase != "Completed") {
		return err
	}
	return tx.auditConfirmedResult(ctx, key, params.EnvelopeSequence, params.Phase, params.Attempt, fence.Attempt)
}

func confirmedStepPhase(step work.StepNumber, cancelling bool) sqlgen.OperationPhase {
	if cancelling {
		return sqlgen.OperationPhaseCancelling
	}
	if _, _, _, build := work.BuildStepPosition(step); build {
		return sqlgen.OperationPhaseBuild
	}
	return sqlgen.OperationPhasePrepare
}

const confirmableHeldResult = `NOT EXISTS (
    SELECT FROM operation_steps s JOIN step_signing_intents i USING (org_id,operation_id,step_no,attempt,lease_fence)
    JOIN signed_envelopes e USING (org_id,operation_id,step_no,sequence_no)
    WHERE (s.org_id,s.operation_id)=(parent.org_id,parent.id) AND s.completed_at IS NULL
      AND NOT EXISTS (SELECT FROM work_receipts r
        WHERE (r.org_id,r.operation_id,r.step_no)=(e.org_id,e.operation_id,e.step_no)
          AND (r.phase='Completed' OR (r.sequence_no=e.sequence_no AND r.phase='Rejected')))
) AND NOT EXISTS (
    SELECT FROM transition_adoptions a WHERE (a.org_id,a.previous_operation_id)=(parent.org_id,parent.id)
) AND NOT EXISTS (
    SELECT FROM operations child
    JOIN change_plans p ON (p.org_id,p.id,p.plan_digest)=(child.org_id,child.plan_id,child.plan_digest)
    WHERE (child.org_id,child.subject_id)=(parent.org_id,parent.id)
      AND child.subject_kind='Operation' AND child.action='planResolveHeldOperation'
      AND p.phase='Applied' AND p.actor_kind='human'
      AND ((p.typed_input->>'resolution',p.sanitized_diff->0->>'Reason')
           IS DISTINCT FROM ('retry','result-unknown'))
) AND NOT EXISTS (
    SELECT FROM domain_events d
    WHERE d.org_id=parent.org_id AND d.event_type='example.codename.deployment.retry'
      AND d.source='operations/'||parent.id::text
      AND NOT EXISTS (
          SELECT FROM operations child JOIN change_plans p ON (p.org_id,p.id,p.plan_digest)=(child.org_id,child.plan_id,child.plan_digest)
          WHERE child.org_id=d.org_id AND child.id::text=d.payload->>'OperationRef'
            AND child.action='planResolveHeldOperation' AND p.phase='Applied' AND p.actor_kind='human'
            AND p.typed_input->>'resolution'='retry' AND p.sanitized_diff->0->>'Reason'='result-unknown'
      )
)`

func (tx *tenantTx) canConfirmHeldResult(ctx context.Context, key ports.StepKey) (bool, error) {
	var confirm bool
	err := tx.raw.QueryRow(ctx, `SELECT `+confirmableHeldResult+`
FROM operations parent WHERE (parent.org_id,parent.id)=($1,$2)`,
		tx.org(), postgresID(work.ID(key.OperationID))).Scan(&confirm)
	return confirm, databaseError("could not check held result confirmation", err)
}

func (tx *tenantTx) auditConfirmedResult(ctx context.Context, key ports.StepKey, sequence int64, phase string, received int32, settled uint32) error {
	_, err := tx.raw.Exec(ctx, `
INSERT INTO audit_events (org_id,public_id,operation_id,request_id,action,result,safe_fields)
SELECT org_id,gen_random_uuid(),id,id,'operation.result-confirmed','completed',
    jsonb_build_object('step',$3::integer,'sequence',$4::bigint,'phase',$5::text,
        'receipt_attempt',$6::integer,'settled_attempt',$7::integer)
FROM operations WHERE (org_id,id)=($1,$2) AND phase <> 'Held'`,
		tx.org(), postgresID(work.ID(key.OperationID)), signedStepNumber(uint32(key.Step)), sequence, phase, received, signedStepNumber(settled))
	return databaseError("could not audit held result confirmation", err)
}

// Called only after the signed receipt has been verified and the step locked.
func (tx *tenantTx) finishVerifiedStep(ctx context.Context, fence ports.LeaseFence, finished bool) error {
	key := fence.Key
	count, err := tx.queries.FinishVerifiedStep(ctx, sqlgen.FinishVerifiedStepParams{
		OrgID: postgresID(key.OrganizationID), OperationID: postgresID(work.ID(key.OperationID)),
		StepNo: signedStepNumber(uint32(key.Step)), Fence: signedStepGeneration(uint64(fence.Token)),
		Attempt: signedStepNumber(fence.Attempt), Digest: fence.WorkDigest[:], Finished: finished,
	})
	if err != nil {
		return databaseError("could not finish verified step", err)
	}
	if count != 1 {
		return ErrFenceLost
	}
	return nil
}

func observedReceiptGeneration(receipt runtime.Receipt) int64 {
	if receipt.Outcome == runtime.OutcomeObserved {
		return signedStepGeneration(uint64(receipt.Resource.Generation))
	}
	return 0
}

func nodeReceiptCode(code string) pgtype.Text {
	if code == "execution-not-authorized" {
		code = string(errcode.AGENT003)
	}
	return pgtype.Text{String: code, Valid: code != ""}
}

func (tx *tenantTx) finishNodeReceipt(ctx context.Context, key ports.StepKey, fence ports.LeaseFence, receipt ports.StepReceipt, cancelling bool) error {
	if _, delivery, pull := work.DockerPullStep(key.Step); (pull && delivery || isDockerSecretDelivery(key.Step)) && !cancelling {
		// A first Rejected runtime delivery stays open for its single reissue.
		retry := isDockerSecretDelivery(key.Step) && receipt.Result.Outcome == runtime.OutcomeRejected && fence.Attempt < 2
		return tx.finishVerifiedStep(ctx, fence, receipt.Result.Outcome != runtime.OutcomeUnknown && !retry)
	}
	if !cancelling && key.Step > 1 {
		buildWork, err := tx.finishBuildReceipt(ctx, key, fence, receipt)
		if err != nil || buildWork {
			return err
		}
		pathWork, err := tx.finishRoutePathReceipt(ctx, fence, receipt)
		if err != nil || pathWork {
			return err
		}
	}
	if err := tx.finishVerifiedStep(ctx, fence, receipt.Result.Outcome == runtime.OutcomeObserved); err != nil {
		return err
	}
	if err := settleStepResult(ctx, tx.queries, key, receipt.Result.Outcome, cancelling); err != nil {
		return err
	}
	if cancelling {
		return nil
	}
	return tx.finishEdgeReceipt(ctx, key, receipt.Result)
}

func receiptMatchesOutcome(phase string, outcome runtime.Outcome) bool {
	switch phase {
	case "Accepted":
		return outcome == 0
	case "Completed":
		return outcome == runtime.OutcomeObserved
	case "Rejected":
		return outcome == runtime.OutcomeRejected
	case "ResultUnknown":
		return outcome == runtime.OutcomeUnknown
	default:
		return false
	}
}
