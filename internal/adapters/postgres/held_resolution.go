package postgres

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/codename-dev/codename/internal/domain/plans/deploy"
	"github.com/codename-dev/codename/internal/domain/releases"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

type heldRollback struct {
	Application work.ID
	Generation  work.Generation
	Deployment  storedDeployment
}

func (db *tenantTx) reviewHeldRollback(ctx context.Context, hold deploymentHold) (heldRollback, error) {
	ref := db.session.scope.Ref()
	parent, err := db.loadScopedDeployment(ctx, sqlgen.LoadScopedHeldDeploymentParams{
		OrgID: db.org(), ID: postgresID(work.ID(hold.Parent)), InstallationID: postgresID(ref.InstallationID),
		ProjectID: postgresID(ref.ProjectID), EnvironmentID: postgresID(ref.EnvironmentID),
	})
	if err != nil {
		return heldRollback{}, lookupError(err)
	}
	if !parent.ReleaseID.Valid {
		return heldRollback{}, errcode.WithDetail(errcode.REQ006, "릴리스가 없는 작업은 되돌릴 수 없습니다.")
	}
	placements, err := db.queries.ReadReleasePlacements(ctx, sqlgen.ReadReleasePlacementsParams{
		OrgID: db.org(), ReleaseID: parent.ReleaseID,
	})
	if err != nil {
		return heldRollback{}, databaseError("could not load held release placements", err)
	}
	app := parent.SubjectID.Bytes
	if _, err := db.lockApplicationGeneration(ctx, app); err != nil {
		return heldRollback{}, err
	}
	activePlacement, err := db.heldRolloutPlacement(ctx, app, hold.Parent)
	if err != nil {
		return heldRollback{}, err
	}
	var revision work.ID
	ids := make([]work.ID, 0, len(placements))
	for _, placement := range placements {
		if activePlacement != (work.ID{}) && placement.PlacementID.Bytes != activePlacement {
			continue
		}
		healthy := placement.LastHealthyRevisionID
		if !healthy.Valid || (revision != (work.ID{}) && revision != healthy.Bytes) {
			return heldRollback{}, errcode.RUN002
		}
		revision = healthy.Bytes
		ids = append(ids, placement.PlacementID.Bytes)
	}
	if len(ids) == 0 {
		return heldRollback{}, errcode.RUN002
	}
	snapshot, err := db.resolveRevisionDeployment(ctx, app, revision, ids)
	if err != nil {
		return heldRollback{}, err
	}
	review, err := deploy.Analyze(snapshot.Base, snapshot.Desired, snapshot.Steps)
	if err != nil {
		return heldRollback{}, err
	}
	if review.Irreversible || review.Risk == model.RiskDestructive {
		return heldRollback{}, errcode.RUN002
	}
	return heldRollback{Application: app, Generation: snapshot.Generation,
		Deployment: storedDeployment{Review: review, Intent: db.deploymentIntent}}, nil
}

func (db *tenantTx) heldRolloutPlacement(ctx context.Context, app work.ID, parent ports.OperationID) (work.ID, error) {
	position := rolloutPosition(db.session.scope.Ref(), app)
	state, err := db.readRollout(ctx, position)
	if err != nil || state.Run == nil || state.Run.Plan.OperationID != work.ID(parent) || state.Run.Current == nil {
		return work.ID{}, err
	}
	return state.Run.Current.PlacementID, nil
}

func (db *tenantTx) acceptHeldRollback(ctx context.Context, plan model.ChangePlan, snapshot deploy.HeldSnapshot) error {
	rollback := db.stagedHeld.Rollback
	if rollback == nil {
		return errcode.PLAN003
	}
	plan.BaseGeneration = rollback.Generation
	return db.insertReleaseForSubject(ctx, plan, work.ID(snapshot.Operation.ID), rollback.Application, rollback.Deployment.Intent)
}

// DispatchHeldResolution applies a skip and closes a rollback's parent before
// the runtime resolver can start the reviewed replacement rollout.
func (store *Store) DispatchHeldResolution(ctx context.Context, principal ports.Principal, notice ports.DispatchNotice) (bool, error) {
	if principal.Kind() != model.SubjectSystem || notice.Step != 1 {
		return false, nil
	}
	key := ports.StepKey{OrganizationID: notice.OrganizationID, OperationID: notice.OperationID,
		Step: notice.Step, TrustGeneration: notice.TrustGeneration}
	var handled bool
	err := store.inWorkerTx(ctx, notice.OrganizationID, func(tx pgx.Tx, q *sqlgen.Queries) error {
		candidate, err := q.ReadHeldResolutionOperation(ctx, sqlgen.ReadHeldResolutionOperationParams{
			OrgID: postgresID(notice.OrganizationID), ID: postgresID(work.ID(notice.OperationID)),
		})
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return databaseError("could not identify held resolution", err)
		}
		var request deploy.ResolveRequest
		if json.Unmarshal(candidate.TypedInput, &request) != nil {
			return errcode.PLAN003
		}
		handled, err = store.applyHeldResolution(ctx, tx, q, principal, key, candidate, request.Resolution)
		return err
	})
	return handled, err
}

func (store *Store) applyHeldResolution(ctx context.Context, tx pgx.Tx, q *sqlgen.Queries, principal ports.Principal,
	key ports.StepKey, candidate sqlgen.ReadHeldResolutionOperationRow, resolution deploy.Resolution) (bool, error) {
	state, err := store.lockOperation(ctx, q, key)
	if err != nil || state.Phase == sqlgen.OperationPhaseSucceeded {
		return true, err
	}
	if err := runnableOperation(state); err != nil {
		return true, errcode.PLAN003
	}
	ref := model.ScopeRef{InstallationID: store.installation, OrganizationID: key.OrganizationID,
		ProjectID: candidate.ProjectID.Bytes, EnvironmentID: candidate.EnvironmentID.Bytes}
	scope, err := model.NewTenantScope(principal, work.ScopeEnvironment, ref)
	if err != nil {
		return true, err
	}
	db := &tenantTx{store: store, raw: tx, queries: q, session: session{scope: scope}}
	row, err := db.loadScopedDeployment(ctx, sqlgen.LoadScopedHeldDeploymentParams{
		OrgID: db.org(), ID: postgresID(work.ID(key.OperationID)), InstallationID: postgresID(store.installation),
		ProjectID: candidate.ProjectID, EnvironmentID: candidate.EnvironmentID,
	})
	if err != nil {
		return true, lookupError(err)
	}
	if !approvedHeldResolution(row, resolution) || (resolution == deploy.Rollback && !row.ReleaseID.Valid) {
		return true, errcode.PLAN003
	}
	hold, err := db.loadReviewedHold(ctx, row)
	if err != nil {
		return true, db.finishAppliedRetryIfConfirmed(ctx, key, row, resolution, err)
	}

	switch resolution {
	case deploy.Retry:
		if hold.reason() == model.ReasonRiskEscalated &&
			(store.rolloutEnqueue == nil || hold.Approved.EffectDigest != hold.Current.EffectDigest) {
			return false, nil
		}
		err = db.resumeHeldParent(ctx, hold, key)
	case deploy.Skip, deploy.Rollback:
		err = db.finishHeldParent(ctx, hold, key, resolution)
	default:
		return true, errcode.PLAN003
	}
	if err != nil || resolution == deploy.Rollback {
		return resolution != deploy.Rollback, err
	}
	return true, settleStep(ctx, q, key, sqlgen.OperationPhaseSucceeded, "")
}

func (db *tenantTx) finishAppliedRetryIfConfirmed(ctx context.Context, key ports.StepKey, row sqlgen.LoadScopedHeldDeploymentRow,
	resolution deploy.Resolution, reviewErr error) error {
	if resolution != deploy.Retry || !errors.Is(reviewErr, errcode.PLAN003) {
		return reviewErr
	}
	completed, err := db.settleReviewedRetry(ctx, key, row)
	if err != nil {
		return err
	}
	if !completed {
		return reviewErr
	}
	return settleStep(ctx, db.queries, key, sqlgen.OperationPhaseSucceeded, "")
}

func (db *tenantTx) settleReviewedRetry(ctx context.Context, child ports.StepKey, row sqlgen.LoadScopedHeldDeploymentRow) (bool, error) {
	var reviewed []deploymentHold
	if json.Unmarshal(row.SanitizedDiff, &reviewed) != nil || len(reviewed) != 1 ||
		reviewed[0].Parent != model.OperationID(row.SubjectID.Bytes) || reviewed[0].Retry.Attempt == 0 {
		return false, nil
	}
	hold := reviewed[0]
	parent := child
	parent.OperationID, parent.Step = hold.Parent, hold.Step
	return db.settleStoredHeldCompletion(ctx, parent, hold.Retry)
}

func (db *tenantTx) settleStoredHeldCompletion(ctx context.Context, key ports.StepKey, retry heldRetryBinding) (bool, error) {
	return db.settleStoredHeldReceipt(ctx, key, retry, "Completed")
}

func (db *tenantTx) settleStoredHeldReceipt(ctx context.Context, key ports.StepKey, retry heldRetryBinding, phase string) (bool, error) {
	rollout, err := db.lockRolloutReceipt(ctx, key)
	if err != nil {
		return false, err
	}
	state, err := db.store.lockOperation(ctx, db.queries, key)
	if err != nil {
		return false, err
	}
	step, _, _, err := lockStepWithOperation(ctx, db.queries, key, state, true, true)
	if err != nil && !errors.Is(err, ErrAlreadyDone) {
		return false, err
	}
	fence, receipt, params, err := db.readStoredHeldReceipt(ctx, key, retry, phase)
	if err != nil || fence.Token == 0 {
		return false, err
	}
	if step.CompletedAt.Valid {
		return true, nil
	}
	if state.Phase != sqlgen.OperationPhaseHeld || state.Reason.String != string(model.ReasonResultUnknown) {
		return false, nil
	}
	if rollout != nil && rollout.state.Run.Current != nil {
		if binding := rollout.state.Run.Current.Receipt; binding != nil && binding.Step != key.Step {
			return false, nil
		}
	}
	if err := db.settleRecordedNodeReceipt(ctx, rollout, state, step, fence, receipt, params, false); err != nil {
		return false, err
	}
	step, err = db.queries.LockStep(ctx, stepParams(key))
	return step.CompletedAt.Valid, databaseError("could not read settled retry step", err)
}

func (db *tenantTx) readStoredHeldReceipt(ctx context.Context, key ports.StepKey, retry heldRetryBinding, phase string) (ports.LeaseFence,
	ports.StepReceipt, sqlgen.RecordVerifiedReceiptParams, error) {
	var resource pgtype.UUID
	var leaseFence, resourceFence, generation int64
	var code pgtype.Text
	params := sqlgen.RecordVerifiedReceiptParams{Attempt: retry.Attempt, Phase: phase, AgentID: postgresID(retry.Agent), TargetID: postgresID(retry.Target)}
	err := db.raw.QueryRow(ctx, `
SELECT r.sequence_no::bigint,r.result_code,r.observed_generation::bigint,i.resource_id,i.resource_fence::bigint,i.lease_fence::bigint
FROM work_receipts r JOIN step_signing_intents i USING (org_id,operation_id,step_no,sequence_no)
WHERE (r.org_id,r.operation_id,r.step_no,r.attempt,r.work_digest,r.agent_id,r.target_id)=($1,$2,$3,$4,$5,$6,$7)
  AND r.phase=$8 AND i.trust_generation=$9`, db.org(), postgresID(work.ID(key.OperationID)), signedStepNumber(uint32(key.Step)),
		retry.Attempt, retry.WorkDigest[:], params.AgentID, params.TargetID, phase, signedStepGeneration(uint64(key.TrustGeneration))).Scan(&params.EnvelopeSequence, &code, &generation, &resource, &resourceFence, &leaseFence)
	if errors.Is(err, pgx.ErrNoRows) {
		return ports.LeaseFence{}, ports.StepReceipt{}, params, nil
	}
	fence := ports.LeaseFence{Key: key, Token: work.ResourceFence(unsignedCounter(leaseFence)), Attempt: unsignedStepNumber(retry.Attempt), WorkDigest: retry.WorkDigest}
	outcome := runtime.OutcomeObserved
	if phase == "Rejected" {
		outcome = runtime.OutcomeRejected
	}
	receipt := ports.StepReceipt{WorkDigest: retry.WorkDigest, Result: runtime.Receipt{Outcome: outcome, Code: code.String,
		Resource: work.ResourceRef{ID: resource.Bytes, Generation: work.Generation(unsignedCounter(generation)), Fence: work.ResourceFence(unsignedCounter(resourceFence))}}}
	params.Fence = leaseFence
	return fence, receipt, params, databaseError("could not read confirmed held retry", err)
}

func (db *tenantTx) resumeHeldParent(ctx context.Context, hold deploymentHold, child ports.StepKey) error {
	parent := child
	parent.OperationID, parent.Step = hold.Parent, hold.Step
	rollout, err := db.lockOperationRollout(ctx, parent, db.store.installation)
	if err != nil {
		return err
	}
	state, err := db.store.lockOperation(ctx, db.queries, parent)
	if err != nil {
		return err
	}
	if state.Phase != sqlgen.OperationPhaseHeld || model.OperationReason(state.Reason.String) != hold.reason() ||
		state.CancelRequestedAt.Valid || db.store.rolloutEnqueue == nil {
		return errcode.PLAN003
	}
	row, err := db.heldParent(ctx, parent.OperationID)
	if err != nil {
		return err
	}
	if _, err := db.reviewHeldBoundary(ctx, row, hold.reason(), deploy.Retry); err != nil {
		return errcode.New(errcode.PLAN003, err)
	}
	if rollout != nil && rollout.state.Run.Current != nil {
		parent.Step = rollout.state.Run.Current.Token.Sequence - 1
	}
	if err := db.claimHeldResolution(ctx, hold, child.OperationID); err != nil {
		return err
	}
	if _, err := db.raw.Exec(ctx, `
UPDATE operation_steps s SET lease_holder=NULL,lease_expires_at=NULL
WHERE (s.org_id,s.operation_id) = ($1,$2) AND s.completed_at IS NULL
  AND NOT EXISTS (
    SELECT FROM step_signing_intents i WHERE (i.org_id,i.operation_id,i.step_no,i.attempt)=(s.org_id,s.operation_id,s.step_no,s.attempt)
  )`, db.org(), postgresID(work.ID(parent.OperationID))); err != nil {
		return databaseError("could not reset unsigned held leases", err)
	}
	phase, err := db.resumeHeldRollout(ctx, rollout, hold.Retry.Attempt != 0)
	if err != nil {
		return err
	}
	if err := settleStep(ctx, db.queries, parent, phase, ""); err != nil {
		return err
	}
	notice, err := (id.Random{}).New()
	if err != nil {
		return err
	}
	if rollout != nil && parent.Step == 0 {
		parent.Step = 1
	}
	return databaseError("could not resume held operation", db.store.rolloutEnqueue(ctx, db.raw, ports.DispatchNotice{
		DispatchRef: ports.DispatchRef{OrganizationID: parent.OrganizationID, OutboxID: notice},
		OperationID: parent.OperationID, Step: parent.Step, TrustGeneration: parent.TrustGeneration,
	}))
}

func (db *tenantTx) resumeHeldRollout(ctx context.Context, rollout *rolloutReceipt, retrySigned bool) (sqlgen.OperationPhase, error) {
	if rollout == nil || rollout.state.Run.Current == nil {
		return sqlgen.OperationPhaseQueued, nil
	}
	run := rollout.state.Run
	phase := sqlgen.OperationPhase(operationPhase(run.Current.Token.Phase))
	if !retrySigned {
		return phase, nil
	}
	run.Status = releases.Pending
	payload, err := json.Marshal(rollout.state)
	if err != nil {
		return phase, err
	}
	return phase, db.saveRolloutCheckpoint(ctx, rollout.position, payload)
}

func (db *tenantTx) finishHeldParent(ctx context.Context, hold deploymentHold, child ports.StepKey, resolution deploy.Resolution) error {
	parent := child
	parent.OperationID, parent.Step = hold.Parent, hold.Step
	app, err := db.queries.ReadHeldParentApplication(ctx, sqlgen.ReadHeldParentApplicationParams{
		OrgID: db.org(), ID: postgresID(work.ID(hold.Parent)),
	})
	if err != nil {
		return lookupError(err)
	}
	position := rolloutPosition(db.session.scope.Ref(), app.Bytes)
	rollout, err := db.readRollout(ctx, position)
	if err != nil {
		return err
	}
	state, err := db.store.lockOperation(ctx, db.queries, parent)
	if err != nil {
		return err
	}
	if resolution == deploy.Rollback && heldParentFinished(state.Phase) {
		claimed, err := db.heldResolutionClaim(ctx, hold.Parent)
		if err != nil || claimed != child.OperationID {
			return errcode.New(errcode.PLAN003, err)
		}
		return nil
	}
	if state.Phase != sqlgen.OperationPhaseHeld || model.OperationReason(state.Reason.String) != hold.reason() {
		return errcode.PLAN003
	}
	earlier, err := db.checkHeldStopEvidence(ctx, hold, resolution)
	if err != nil {
		return err
	}

	if err := db.claimHeldResolution(ctx, hold, child.OperationID); err != nil {
		return err
	}
	phase := sqlgen.OperationPhaseCancelled
	if earlier {
		phase = sqlgen.OperationPhasePartiallyApplied
	}
	if err := settleStep(ctx, db.queries, parent, phase, ""); err != nil {
		return err
	}
	if err := db.stopHeldRollout(ctx, position, app.Bytes, rollout, hold.Parent, phase); err != nil {
		return err
	}
	fields, _ := json.Marshal(map[string]string{"resolution": string(resolution), "parent": work.ID(hold.Parent).String()})
	return databaseError("could not append held resolution audit", db.queries.WriteTenantAudit(ctx, sqlgen.WriteTenantAuditParams{
		OrgID: db.org(), OperationID: postgresID(work.ID(child.OperationID)), RequestID: postgresID(work.ID(child.OperationID)),
		SubjectActor: postgresID(work.ID(db.session.PrincipalID())), Action: "operation.resolve-held", Result: "completed", SafeFields: fields,
	}))
}

func (db *tenantTx) checkHeldStopEvidence(ctx context.Context, hold deploymentHold, resolution deploy.Resolution) (bool, error) {
	effects, err := db.queries.HeldStepEffects(ctx, sqlgen.HeldStepEffectsParams{
		OrgID: db.org(), OperationID: postgresID(work.ID(hold.Parent)),
	})
	if err != nil {
		return false, databaseError("could not verify held deployment effects", err)
	}
	if effects.Unconfirmed && hold.reason() != model.ReasonResultUnknown {
		return false, errcode.PLAN003
	}
	if hold.reason() != model.ReasonResultUnknown {
		return effects.Earlier, nil
	}
	if _, err := db.reviewUnknownEffect(ctx, hold.Parent, resolution); err != nil {
		return false, errcode.New(errcode.PLAN003, err)
	}
	if effects.Earlier {
		return true, nil
	}
	var completed bool
	err = db.raw.QueryRow(ctx, `SELECT EXISTS (SELECT FROM work_receipts
WHERE (org_id,operation_id)=($1,$2) AND phase='Completed')`, db.org(), postgresID(work.ID(hold.Parent))).Scan(&completed)
	return completed, databaseError("could not check completed effects before stopping", err)
}

func (h deploymentHold) reason() model.OperationReason {
	if h.Reason == "" {
		return model.ReasonRiskEscalated
	}
	return h.Reason
}

func heldParentFinished(phase sqlgen.OperationPhase) bool {
	return phase == sqlgen.OperationPhaseCancelled || phase == sqlgen.OperationPhasePartiallyApplied
}

func (db *tenantTx) stopHeldRollout(ctx context.Context, position sqlgen.ReadRolloutCheckpointParams, app work.ID,
	rollout releases.State, parent ports.OperationID, phase sqlgen.OperationPhase) error {
	if rollout.Run == nil || rollout.Run.Plan.OperationID != work.ID(parent) {
		return nil
	}
	return db.finishStoppedRollout(ctx, position, app, &rollout, parent, phase == sqlgen.OperationPhasePartiallyApplied)
}
