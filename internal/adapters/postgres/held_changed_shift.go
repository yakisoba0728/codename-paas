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
	"github.com/jackc/pgx/v5/pgtype"
)

func (db *tenantTx) acceptChangedHeldShift(ctx context.Context, plan model.ChangePlan, app pgtype.UUID, hold deploymentHold) error {
	parent, err := db.heldParent(ctx, hold.Parent)
	if err != nil || !changedShiftParent(parent) {
		return errcode.New(errcode.PLAN003, err)
	}
	position := rolloutPosition(plan.Scope, app.Bytes)
	state, err := db.readRollout(ctx, position)
	if err != nil || !matchesChangedShift(state, hold) {
		return errcode.New(errcode.PLAN003, err)
	}
	if err := db.checkChangedShiftReview(ctx, app, parent, hold); err != nil {
		return err
	}
	placement := postgresID(hold.ChangedShift)
	shifts, err := db.dockerRouteShifts(ctx, app, []pgtype.UUID{placement}, true)
	if err != nil || len(shifts) == 0 {
		return errcode.New(errcode.PLAN003, err)
	}
	operation, err := db.queries.ReadReleaseForOperation(ctx, sqlgen.ReadReleaseForOperationParams{
		OrgID: db.org(), PlanID: postgresID(work.ID(plan.ID)),
	})
	if err != nil || operation.SubjectID.Bytes != work.ID(hold.Parent) {
		return errcode.New(errcode.PLAN003, err)
	}
	linked, err := db.queries.AttachAcceptedRelease(ctx, sqlgen.AttachAcceptedReleaseParams{
		OrgID: db.org(), ID: operation.ID, ReleaseID: parent.ReleaseID,
	})
	if err != nil || linked != 1 {
		return errcode.New(errcode.PLAN003, err)
	}
	return db.reserveDockerRouteShifts(ctx, operation.ID, shifts,
		map[pgtype.UUID]int32{placement: signedStepNumber(uint32(hold.Step))}, len(state.Run.Plan.Deployments))
}

func changedShiftParent(parent sqlgen.LoadScopedHeldDeploymentRow) bool {
	return parent.Action == string(deploy.Action) && parent.ReleaseID.Valid
}

func (db *tenantTx) reviewChangedHeldShift(ctx context.Context, parent sqlgen.LoadScopedHeldDeploymentRow, hold deploymentHold) error {
	state, err := db.readRolloutSnapshot(ctx, rolloutPosition(db.session.scope.Ref(), parent.SubjectID.Bytes))
	if err != nil {
		return err
	}
	if !changedShiftParent(parent) || !matchesChangedShift(state, hold) {
		return errcode.WithDetail(errcode.REQ006, "변경된 라우트 효과를 이 보류 단계에서 재시도할 수 없습니다. 건너뛰거나 되돌린 뒤 새 계획을 만드세요.")
	}
	return nil
}

func matchesChangedShift(state releases.State, hold deploymentHold) bool {
	return state.Run != nil && state.Run.Plan.OperationID == work.ID(hold.Parent) && state.Run.Current != nil &&
		state.Run.Current.PlacementID == hold.ChangedShift && state.Run.Current.Token.Phase == releases.Shift &&
		state.Run.Current.Token.Target.Kind == work.RuntimeDocker &&
		state.Run.Current.Token.Sequence == hold.Step+1 && state.Run.Current.RouteShiftIndex == 0 && state.Run.Current.Receipt == nil
}

func (db *tenantTx) checkChangedShiftReview(ctx context.Context, app pgtype.UUID, parent sqlgen.LoadScopedHeldDeploymentRow,
	hold deploymentHold) error {
	var reviews []storedDeployment
	if json.Unmarshal(parent.SanitizedDiff, &reviews) != nil || len(reviews) != 1 {
		return errcode.PLAN003
	}
	vector, err := db.readChangedShiftVector(ctx, app.Bytes, true)
	if err != nil {
		return err
	}
	digest, err := changedShiftDigest(hold.Approved.EffectDigest, hold.ChangedShift, vector.Routes)
	if err != nil || digest != hold.Current.EffectDigest {
		return errcode.New(errcode.PLAN003, err)
	}
	return nil
}

func (db *tenantTx) readChangedShiftVector(ctx context.Context, app work.ID, lock bool) (deploy.Vector, error) {
	query := `
SELECT id,route_generation::bigint,exposure_mode::text,false
FROM routes WHERE (org_id,application_id)=($1,$2) ORDER BY id`
	if lock {
		query += ` FOR UPDATE`
	}
	rows, err := db.raw.Query(ctx, query, db.org(), postgresID(app))
	if err != nil {
		return deploy.Vector{}, databaseError("could not read reviewed route generations", err)
	}
	return shiftRouteVector(rows, deploy.Vector{})
}

// ChangedHeldShift resolves the applied child's dispatch back to the held
// command, while retaining the child's separate work key.
type ChangedHeldShift struct {
	Scope       model.ScopeRef
	Application work.ID
	Parent      ports.StepKey
	Command     releases.Command
}

func (store *Store) ChangedHeldShift(ctx context.Context, principal ports.Principal, notice ports.DispatchNotice) (ChangedHeldShift, error) {
	var effect ChangedHeldShift
	if principal.Kind() != model.SubjectSystem || notice.Step != 1 {
		return effect, nil
	}
	err := store.inWorkerTx(ctx, notice.OrganizationID, func(tx pgx.Tx, q *sqlgen.Queries) error {
		candidate, err := q.ReadHeldResolutionOperation(ctx, sqlgen.ReadHeldResolutionOperationParams{
			OrgID: postgresID(notice.OrganizationID), ID: postgresID(work.ID(notice.OperationID)),
		})
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && candidate.Phase == sqlgen.OperationPhaseSucceeded) {
			return nil
		}
		if err != nil {
			return lookupError(err)
		}
		ref := model.ScopeRef{InstallationID: store.installation, OrganizationID: notice.OrganizationID,
			ProjectID: candidate.ProjectID.Bytes, EnvironmentID: candidate.EnvironmentID.Bytes}
		scope, err := model.NewTenantScope(principal, work.ScopeEnvironment, ref)
		if err != nil {
			return err
		}
		db := &tenantTx{store: store, raw: tx, queries: q, session: session{scope: scope}}
		effect, err = db.prepareChangedHeldShift(ctx, notice)
		return err
	})
	return effect, err
}

func (db *tenantTx) prepareChangedHeldShift(ctx context.Context, notice ports.DispatchNotice) (ChangedHeldShift, error) {
	ref := db.session.scope.Ref()
	key := ports.StepKey{OrganizationID: notice.OrganizationID, OperationID: notice.OperationID, TrustGeneration: notice.TrustGeneration}
	row, err := db.loadScopedDeployment(ctx, sqlgen.LoadScopedHeldDeploymentParams{OrgID: db.org(), ID: postgresID(work.ID(key.OperationID)),
		InstallationID: postgresID(ref.InstallationID), ProjectID: postgresID(ref.ProjectID), EnvironmentID: postgresID(ref.EnvironmentID)})
	if err != nil {
		return ChangedHeldShift{}, lookupError(err)
	}
	if !approvedHeldResolution(row, deploy.Retry) || !row.ReleaseID.Valid {
		return ChangedHeldShift{}, nil
	}
	parent := key
	parent.OperationID = model.OperationID(row.SubjectID.Bytes)
	rollout, err := db.lockOperationRollout(ctx, parent, ref.InstallationID)
	if err != nil || rollout == nil {
		return ChangedHeldShift{}, errcode.New(errcode.PLAN003, err)
	}
	status, err := db.store.lockOperation(ctx, db.queries, parent)
	if err != nil || status.Phase != sqlgen.OperationPhaseHeld || status.Reason.String != string(model.ReasonRiskEscalated) {
		return ChangedHeldShift{}, errcode.New(errcode.PLAN003, err)
	}
	child, err := db.store.lockOperation(ctx, db.queries, key)
	if err != nil {
		return ChangedHeldShift{}, err
	}
	if err := runnableOperation(child); err != nil {
		return ChangedHeldShift{}, err
	}
	hold, err := db.loadReviewedHold(ctx, row)
	if err != nil || !matchesChangedShiftDispatch(rollout.state, hold, key.OperationID) {
		return ChangedHeldShift{}, errcode.New(errcode.PLAN003, err)
	}
	if err := db.claimHeldResolution(ctx, hold, key.OperationID); err != nil {
		return ChangedHeldShift{}, err
	}
	if err := settleStep(ctx, db.queries, key, sqlgen.OperationPhaseShift, ""); err != nil {
		return ChangedHeldShift{}, err
	}
	parent.Step = hold.Step
	return ChangedHeldShift{Scope: ref, Application: rollout.app, Parent: parent, Command: *rollout.state.Run.Current}, nil
}

func matchesChangedShiftDispatch(state releases.State, hold deploymentHold, child model.OperationID) bool {
	if state.Run == nil || state.Run.Current == nil {
		return false
	}
	command := state.Run.Current
	if command.Receipt != nil && command.Receipt.Operation != work.ID(child) {
		return false
	}
	adjusted := *state.Run
	current := *command
	current.Receipt, current.RouteShiftIndex = nil, 0
	adjusted.Current, state.Run = &current, &adjusted
	return matchesChangedShift(state, hold)
}
