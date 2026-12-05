package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"maps"
	"slices"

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

// CheckProductRolloutShift reviews hazards that can change before a selector write.
func (s *Store) CheckProductRolloutShift(ctx context.Context, scope model.TenantScope, app work.ID,
	notice ports.DispatchNotice, command releases.Command) error {
	ref := scope.Ref()
	if s.role != Worker || scope.Kind() != work.ScopeEnvironment || scope.Subject().Kind() != model.SubjectSystem ||
		ref.InstallationID != s.installation || ref.OrganizationID != notice.OrganizationID ||
		command.Token.OperationID != work.ID(notice.OperationID) || command.Token.Phase != releases.Shift {
		return ErrTenantScope
	}
	var held bool
	err := s.InTenantTx(ctx, scope, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
		key := ports.StepKey{OrganizationID: notice.OrganizationID, OperationID: notice.OperationID,
			Step: notice.Step, TrustGeneration: notice.TrustGeneration}
		var err error
		held, err = tx.(*tenantTx).checkRolloutShift(ctx, app, key, command)
		return err
	})
	if err == nil && held {
		return errcode.WORK002
	}
	return err
}

func (db *tenantTx) checkRolloutShift(ctx context.Context, app work.ID, key ports.StepKey, command releases.Command) (bool, error) {
	state, err := db.store.lockOperation(ctx, db.queries, key)
	if err != nil {
		return false, err
	}
	if err := runnableOperation(state); err != nil {
		return false, err
	}
	row, err := db.heldParent(ctx, key.OperationID)
	if errors.Is(err, errcode.RES001) || (err == nil && row.Action != string(deploy.Action)) {
		return false, nil
	}
	if err != nil || !rolloutApplicationMatches(row, app) || !row.AppliedReview {
		return false, errcode.New(errcode.PLAN003, err)
	}
	// An issued shift is settled by its receipt. The risk boundary governs the next effect.
	effects, err := db.queries.HeldStepEffects(ctx, sqlgen.HeldStepEffectsParams{OrgID: db.org(), OperationID: row.ID})
	if err != nil || effects.Unconfirmed {
		return false, lookupError(err)
	}
	var reviews []storedDeployment
	if json.Unmarshal(row.SanitizedDiff, &reviews) != nil {
		return false, errcode.PLAN003
	}
	if len(reviews) == 0 {
		return false, nil
	}
	if len(reviews) != 1 {
		return false, errcode.PLAN003
	}
	review := reviews[0].Review
	index := slices.IndexFunc(review.Steps, func(s deploy.RatedStep) bool { return s.Stage == deploy.Shift })
	if index < 0 {
		return false, errcode.PLAN003
	}
	approved := review.Steps[index]
	current, err := db.currentShiftHazards(ctx, app, key.OperationID, command, review, approved)
	if err != nil || deploy.CoversStep(approved, current) {
		return false, err
	}
	allowed, err := db.approvedShiftRetry(ctx, key, current)
	if err != nil || allowed {
		return false, err
	}
	return true, db.recordShiftRiskHold(ctx, key, approved, current, command.PlacementID)
}

func (db *tenantTx) currentShiftHazards(ctx context.Context, app work.ID, operation ports.OperationID, command releases.Command,
	review deploy.Review, approved deploy.RatedStep) (deploy.RatedStep, error) {
	args := sqlgen.ReadDeployPlacementsParams{
		OrgID: db.org(), ApplicationID: postgresID(app), Ids: []pgtype.UUID{postgresID(command.PlacementID)},
	}
	placements, err := db.queries.ReadDeployPlacements(ctx, args)
	if err != nil || len(placements) != 1 {
		return deploy.RatedStep{}, errcode.New(errcode.PLAN003, err)
	}
	rows, err := db.raw.Query(ctx, `
SELECT r.id,r.route_generation::bigint,r.exposure_mode::text,EXISTS (
    SELECT FROM approved_docker_route_shifts s
    WHERE (s.org_id,s.operation_id,s.route_id,s.route_generation)=(r.org_id,$3,r.id,r.route_generation)
)
FROM routes r WHERE (r.org_id,r.application_id)=($1,$2)
ORDER BY r.id`, args.OrgID, args.ApplicationID, postgresID(work.ID(operation)))
	if err != nil {
		return deploy.RatedStep{}, databaseError("could not read live rollout route risks", err)
	}
	live, err := shiftRouteVector(rows, review.Desired)
	if err != nil {
		return deploy.RatedStep{}, err
	}
	step := approved.Step
	if command.Token.Target.Kind == work.RuntimeDocker && !maps.Equal(review.Desired.Routes, live.Routes) && len(live.Routes) != 0 {
		actual, readErr := db.readChangedShiftVector(ctx, app, false)
		if readErr != nil {
			return deploy.RatedStep{}, readErr
		}
		step.EffectDigest, err = changedShiftDigest(approved.EffectDigest, command.PlacementID, actual.Routes)
		if err != nil {
			return deploy.RatedStep{}, err
		}
	}
	placement := placements[0]
	step.MayLoseData = step.MayLoseData || placement.Availability == "stateful" &&
		placement.ActiveRevisionID.Valid && placement.ActiveRevisionID.Bytes != command.Desired.ID
	return deploy.Reassess(step, review.Desired, live), nil
}

func shiftRouteVector(rows pgx.Rows, reviewed deploy.Vector) (deploy.Vector, error) {
	defer rows.Close()
	live := deploy.Vector{Routes: make(map[work.ID]deploy.RouteVersion)}
	for rows.Next() {
		var route pgtype.UUID
		var generation int64
		var exposure string
		var approvedShift bool
		if err := rows.Scan(&route, &generation, &exposure, &approvedShift); err != nil {
			return deploy.Vector{}, databaseError("could not read live rollout route risks", err)
		}
		version := deploy.RouteVersion{Generation: work.Generation(unsignedCounter(generation)), Public: exposure != ""}
		before := reviewed.Routes[route.Bytes]
		// Accepting the same release reserves exactly its next route generation.
		if approvedShift && before.Generation > 0 && version.Generation == before.Generation+1 {
			version.Generation = before.Generation
		}
		live.Routes[route.Bytes] = version
	}
	return live, databaseError("could not read live rollout route risks", rows.Err())
}

func (db *tenantTx) approvedShiftRetry(ctx context.Context, key ports.StepKey, current deploy.RatedStep) (bool, error) {
	claim, err := db.heldResolutionClaim(ctx, key.OperationID)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	ref := db.session.scope.Ref()
	row, err := db.loadScopedDeployment(ctx, sqlgen.LoadScopedHeldDeploymentParams{
		OrgID: db.org(), ID: postgresID(work.ID(claim)), InstallationID: postgresID(ref.InstallationID),
		ProjectID: postgresID(ref.ProjectID), EnvironmentID: postgresID(ref.EnvironmentID),
	})
	if err != nil || !approvedHeldResolution(row, deploy.Retry) || row.SubjectID.Bytes != work.ID(key.OperationID) {
		return false, lookupError(err)
	}
	var reviews []deploymentHold
	return json.Unmarshal(row.SanitizedDiff, &reviews) == nil && len(reviews) == 1 &&
		reviews[0].Step == key.Step && reviews[0].Current == current, nil
}

func changedShiftDigest(approved work.Digest, placement work.ID, routes map[work.ID]deploy.RouteVersion) (work.Digest, error) {
	body, err := json.Marshal(struct {
		Approved  work.Digest
		Placement work.ID
		Routes    map[work.ID]deploy.RouteVersion
	}{approved, placement, routes})
	if err != nil {
		return work.Digest{}, err
	}
	return sha256.Sum256(append([]byte("codename/held-docker-shift/v1\x00"), body...)), nil
}

func (db *tenantTx) recordShiftRiskHold(ctx context.Context, key ports.StepKey, approved, current deploy.RatedStep, placement work.ID) error {
	body, err := json.Marshal(current)
	if err != nil {
		return err
	}
	hold := deploymentHold{Parent: key.OperationID, Step: key.Step, Evidence: sha256.Sum256(body), Approved: approved, Current: current}
	if approved.EffectDigest != current.EffectDigest {
		hold.ChangedShift = placement
	}
	if err := settleStep(ctx, db.queries, key, sqlgen.OperationPhaseHeld, string(model.ReasonRiskEscalated)); err != nil {
		return err
	}
	ref := db.session.scope.Ref()
	payload, err := json.Marshal(hold)
	if err != nil {
		return err
	}
	if err := db.queries.AppendDeploymentHold(ctx, sqlgen.AppendDeploymentHoldParams{
		OrgID: db.org(), ProjectID: postgresID(ref.ProjectID), EnvironmentID: postgresID(ref.EnvironmentID),
		Source: heldSource(key.OperationID), Payload: payload,
	}); err != nil {
		return databaseError("could not persist held rollout risk", err)
	}
	fields, _ := json.Marshal(map[string]string{"detail": deploy.EscalationDetail(approved, current)})
	operation := postgresID(work.ID(key.OperationID))
	return databaseError("could not audit held rollout risk", db.queries.WriteTenantAudit(ctx, sqlgen.WriteTenantAuditParams{
		OrgID: db.org(), OperationID: operation, RequestID: operation,
		Action: "operation.risk-escalated", Result: "denied", SafeFields: fields,
	}))
}
