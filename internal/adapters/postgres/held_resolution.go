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
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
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
		return heldRollback{}, errcode.RUN002
	}
	placements, err := db.queries.ReadReleasePlacements(ctx, sqlgen.ReadReleasePlacementsParams{
		OrgID: db.org(), ReleaseID: parent.ReleaseID,
	})
	if err != nil {
		return heldRollback{}, databaseError("could not load held release placements", err)
	}
	app := parent.SubjectID.Bytes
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
		if request.Resolution != deploy.Skip && request.Resolution != deploy.Rollback {
			return nil
		}
		handled = request.Resolution == deploy.Skip
		return store.applyHeldResolution(ctx, tx, q, principal, key, candidate, request.Resolution)
	})
	return handled, err
}

func (store *Store) applyHeldResolution(ctx context.Context, tx pgx.Tx, q *sqlgen.Queries, principal ports.Principal,
	key ports.StepKey, candidate sqlgen.ReadHeldResolutionOperationRow, resolution deploy.Resolution) error {
	state, err := store.lockOperation(ctx, q, key)
	if err != nil || state.Phase == sqlgen.OperationPhaseSucceeded {
		return err
	}
	if err := runnableOperation(state); err != nil {
		return errcode.PLAN003
	}
	ref := model.ScopeRef{InstallationID: store.installation, OrganizationID: key.OrganizationID,
		ProjectID: candidate.ProjectID.Bytes, EnvironmentID: candidate.EnvironmentID.Bytes}
	scope, err := model.NewTenantScope(principal, work.ScopeEnvironment, ref)
	if err != nil {
		return err
	}
	db := &tenantTx{store: store, raw: tx, queries: q, session: session{scope: scope}}
	row, err := db.loadScopedDeployment(ctx, sqlgen.LoadScopedHeldDeploymentParams{
		OrgID: db.org(), ID: postgresID(work.ID(key.OperationID)), InstallationID: postgresID(store.installation),
		ProjectID: candidate.ProjectID, EnvironmentID: candidate.EnvironmentID,
	})
	if err != nil {
		return lookupError(err)
	}
	if !approvedHeldResolution(row, resolution) || (resolution == deploy.Rollback && !row.ReleaseID.Valid) {
		return errcode.PLAN003
	}
	hold, err := db.loadReviewedHold(ctx, row)
	if err != nil {
		return err
	}
	if err := db.finishHeldParent(ctx, hold, key, resolution); err != nil || resolution == deploy.Rollback {
		return err
	}
	return settleStep(ctx, q, key, sqlgen.OperationPhaseSucceeded, "")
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
	if state.Phase != sqlgen.OperationPhaseHeld || state.Reason.String != string(model.ReasonRiskEscalated) {
		return errcode.PLAN003
	}
	effects, err := db.queries.HeldStepEffects(ctx, sqlgen.HeldStepEffectsParams{
		OrgID: db.org(), OperationID: postgresID(work.ID(hold.Parent)), HeldStep: signedStepNumber(uint32(hold.Step)),
	})
	if err != nil {
		return databaseError("could not verify held deployment effects", err)
	}
	if effects.Unconfirmed {
		return errcode.WORK002
	}
	if err := db.claimHeldResolution(ctx, hold, child.OperationID); err != nil {
		return err
	}
	phase := sqlgen.OperationPhaseCancelled
	if effects.Earlier {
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

func heldParentFinished(phase sqlgen.OperationPhase) bool {
	return phase == sqlgen.OperationPhaseCancelled || phase == sqlgen.OperationPhasePartiallyApplied
}

func (db *tenantTx) stopHeldRollout(ctx context.Context, position sqlgen.ReadRolloutCheckpointParams, app work.ID,
	rollout releases.State, parent ports.OperationID, phase sqlgen.OperationPhase) error {
	if rollout.Run == nil || rollout.Run.Plan.OperationID != work.ID(parent) {
		return nil
	}
	if err := rollout.StopBeforeEffect(work.ID(parent)); err != nil {
		return err
	}
	if rollout.Run.Status == releases.PartiallyApplied && phase != sqlgen.OperationPhasePartiallyApplied {
		return errcode.WORK002
	}
	payload, err := json.Marshal(rollout)
	if err != nil {
		return err
	}
	return db.writeRollout(ctx, position, app, rollout, payload)
}
