package postgres

import (
	"context"

	"github.com/codename-dev/codename/internal/domain/plans/deploy"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func prepareLiveScale(ctx context.Context, tx *tenantTx, evaluation *PlanEvaluation, fence *hierarchyFingerprint,
	input hierarchyInput, replicas int32) error {
	app := evaluation.Resource.Resource.ID
	ref := evaluation.Resource.Scope
	position := rolloutPosition(ref, app)
	if err := tx.queries.LockReleaseApplication(ctx, ref.OrganizationID.String()+"/"+position.Source); err != nil {
		return lookupError(err)
	}
	placement, err := tx.queries.ReadLiveScaleBoundary(ctx, sqlgen.ReadLiveScaleBoundaryParams{
		OrgID: tx.org(), AppID: postgresID(app), PlacementID: postgresID(input.Placement),
	})
	if err != nil {
		return unknownOperation(err)
	}
	if !canRollLiveScale(placement, replicas, input.Replicas) {
		return nil
	}
	snapshot, err := tx.resolveRevisionRollout(ctx, app, placement.Revision.Bytes, []work.ID{input.Placement}, &input.Replicas)
	if err != nil {
		return err
	}
	review, err := deploy.Analyze(snapshot.Base, snapshot.Desired, snapshot.Steps)
	if err != nil {
		return err
	}
	fence.LiveReview, err = review.Digest()
	if err != nil {
		return err
	}
	fence.Blocked = false
	evaluation.Risk, evaluation.Irreversible = review.Risk, review.Irreversible
	tx.stagedReview = storedDeployment{Review: review, Intent: tx.deploymentIntent}
	return nil
}

func canRollLiveScale(binding sqlgen.ReadLiveScaleBoundaryRow, before, after int32) bool {
	if binding.InProgress || binding.Revision.Bytes == (work.ID{}) || binding.Availability != "replicated" || after <= 0 || before == after {
		return false
	}
	switch binding.Runtime {
	case "docker":
		// One replica per host. Removing serving Docker slots also requires
		// evidence of route withdrawal and drain for the specific slot.
		return after > before && int64(after) <= binding.ReadyTargets
	case "kubernetes":
		return binding.ReadyTargets == 1
	default:
		return false
	}
}

func acceptLiveScale(ctx context.Context, tx *tenantTx, app work.ID, plan model.ChangePlan, spec []byte, digest work.Digest) error {
	if err := hierarchyWrite(tx.queries.SaveLiveScaleSpec(ctx, sqlgen.SaveLiveScaleSpecParams{
		OrgID: tx.org(), AppID: postgresID(app), Generation: signedStepGeneration(uint64(plan.BaseGeneration)), Spec: spec, SpecDigest: digest[:],
	})); err != nil {
		return err
	}
	return tx.insertRelease(ctx, plan, app, tx.stagedReview.Intent)
}

func (tx *tenantTx) liveScaleEffectCurrent(ctx context.Context, fence ports.LeaseFence, action string, intent deploymentIntent) (bool, error) {
	if action != string(deploy.ScaleAction) {
		return true, nil
	}
	if len(intent.Placements) != 1 {
		return false, nil
	}
	current, err := tx.queries.ApprovedLiveScaleStillCurrent(ctx, sqlgen.ApprovedLiveScaleStillCurrentParams{
		OrgID: tx.org(), OperationID: postgresID(work.ID(fence.Key.OperationID)), RevisionID: postgresID(intent.Revision),
		StepNo: signedStepNumber(uint32(fence.Key.Step)), PlacementID: intent.Placements[0],
	})
	return current, lookupError(err)
}
