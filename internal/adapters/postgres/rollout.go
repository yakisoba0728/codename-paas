package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"

	"github.com/codename-dev/codename/internal/domain/releases"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

func (store *Store) UpdateRollout(ctx context.Context, scope model.TenantScope, app work.ID, update func(*releases.State) error) error {
	if update == nil {
		return ErrTenantScope
	}
	return store.updateRollout(ctx, scope, app, func(_ *tenantTx, state *releases.State) error { return update(state) })
}

// SettleRollout records the result of a stage that waits on no receipt and queues the stage after it.
func (store *Store) SettleRollout(ctx context.Context, scope model.TenantScope, app work.ID, key ports.StepKey, routeShiftIndex uint32, result releases.Result) error {
	return store.updateRollout(ctx, scope, app, func(db *tenantTx, state *releases.State) error {
		run := state.Run
		if run == nil || run.Current == nil || run.Current.Token != result.Token {
			return state.Record(result)
		}
		if run.Current.Receipt != nil || run.Current.RouteShiftIndex != routeShiftIndex {
			return errcode.WORK001
		}
		if err := state.Record(result); err != nil {
			return err
		}
		return enqueueNextRollout(ctx, db, state, key)
	})
}

// SettleRolloutFailure settles a failed stage like SettleRollout and records
// the failure class its evidence established in the same transaction. The
// class stays through a later discard of the candidate.
func (store *Store) SettleRolloutFailure(ctx context.Context, scope model.TenantScope, app work.ID, key ports.StepKey,
	routeShiftIndex uint32, result releases.Result, failureClass string) error {
	if result.Effect != releases.Failed || failureClass == "" {
		return errcode.WORK001
	}
	return store.updateRollout(ctx, scope, app, func(db *tenantTx, state *releases.State) error {
		run := state.Run
		if run == nil || run.Current == nil || run.Current.Token != result.Token {
			return state.Record(result)
		}
		if run.Current.Receipt != nil || run.Current.RouteShiftIndex != routeShiftIndex {
			return errcode.WORK001
		}
		if err := state.Record(result); err != nil {
			return err
		}
		if _, err := db.raw.Exec(ctx, `UPDATE operations SET failure_class=$3
WHERE org_id=$1 AND id=$2 AND failure_class IS NULL AND finished_at IS NULL`,
			db.org(), postgresID(work.ID(key.OperationID)), failureClass); err != nil {
			return databaseError("could not record the rollout failure class", err)
		}
		return enqueueNextRollout(ctx, db, state, key)
	})
}

func (store *Store) updateRollout(ctx context.Context, scope model.TenantScope, app work.ID,
	update func(*tenantTx, *releases.State) error) error {
	if store.role != Worker || scope.Kind() != work.ScopeEnvironment || scope.Subject().Kind() != model.SubjectSystem ||
		app == (work.ID{}) || scope.Ref().InstallationID != store.installation {
		return ErrTenantScope
	}
	return store.InTenantTx(ctx, scope, ports.ReadWrite, func(ctx context.Context, txn ports.TenantTx) error {
		db := txn.(*tenantTx)
		position := rolloutPosition(scope.Ref(), app)
		state, err := db.readRollout(ctx, position)
		if err != nil {
			return err
		}
		before, err := json.Marshal(state)
		if err != nil {
			return err
		}
		if err := update(db, &state); err != nil {
			return err
		}
		after, err := json.Marshal(state)
		if err != nil || bytes.Equal(before, after) {
			return err
		}
		return db.writeRollout(ctx, position, app, state, after)
	})
}

func rolloutPosition(ref model.ScopeRef, app work.ID) sqlgen.ReadRolloutCheckpointParams {
	return sqlgen.ReadRolloutCheckpointParams{
		OrgID: postgresID(ref.OrganizationID), ProjectID: postgresID(ref.ProjectID),
		EnvironmentID: postgresID(ref.EnvironmentID), Source: "application/" + app.String(),
	}
}

func (db *tenantTx) readRollout(ctx context.Context, params sqlgen.ReadRolloutCheckpointParams) (releases.State, error) {
	var state releases.State
	if err := db.queries.LockReleaseApplication(ctx, work.ID(params.OrgID.Bytes).String()+"/"+params.Source); err != nil {
		return state, databaseError("could not lock application rollout", err)
	}
	return db.readRolloutSnapshot(ctx, params)
}

func (db *tenantTx) readRolloutSnapshot(ctx context.Context, params sqlgen.ReadRolloutCheckpointParams) (releases.State, error) {
	var state releases.State
	payload, err := db.queries.ReadRolloutCheckpoint(ctx, params)
	if errors.Is(err, pgx.ErrNoRows) {
		return state, nil
	}
	if err != nil {
		return state, databaseError("could not read rollout checkpoint", err)
	}
	err = json.Unmarshal(payload, &state)
	return state, err
}

func (db *tenantTx) writeRollout(ctx context.Context, position sqlgen.ReadRolloutCheckpointParams,
	app work.ID, state releases.State, payload []byte) error {
	if state.Run == nil || state.Run.Plan.Generation > math.MaxInt64 {
		return errcode.RUN002
	}
	verification := sqlgen.VerifyRolloutReleaseParams{
		OrgID: position.OrgID, ProjectID: position.ProjectID, EnvironmentID: position.EnvironmentID,
		ApplicationID: postgresID(app), ID: postgresID(state.Run.Plan.OperationID),
	}
	if state.Run.Plan.Restart {
		if err := db.projectRestartRollout(ctx, app, state); err != nil {
			return err
		}
		return db.saveRolloutCheckpoint(ctx, position, payload)
	}
	generation, err := db.queries.VerifyRolloutRelease(ctx, verification)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && generation != int64(state.Run.Plan.Generation)) {
		return errcode.AGENT003
	}
	if err != nil {
		return databaseError("could not match rollout to an accepted release", err)
	}
	if err := db.projectRollout(ctx, verification, state, generation); err != nil {
		return err
	}
	return db.saveRolloutCheckpoint(ctx, position, payload)
}

func (db *tenantTx) saveRolloutCheckpoint(ctx context.Context, position sqlgen.ReadRolloutCheckpointParams, payload []byte) error {
	return databaseError("could not append rollout checkpoint", db.queries.AppendRolloutCheckpoint(ctx, sqlgen.AppendRolloutCheckpointParams{
		OrgID: position.OrgID, ProjectID: position.ProjectID, EnvironmentID: position.EnvironmentID,
		Source: position.Source, Payload: payload,
	}))
}

func (db *tenantTx) projectRollout(ctx context.Context, args sqlgen.VerifyRolloutReleaseParams, state releases.State, generation int64) error {
	if err := db.projectRolloutTargets(ctx, args, state, generation); err != nil {
		return err
	}
	run := state.Run
	phase := "Progressing"
	switch run.Status {
	case releases.Successful:
		phase = "Ready"
	case releases.PartiallyApplied:
		phase = "Mixed"
	case releases.Unsuccessful, releases.EffectUnknown:
		phase = "Degraded"
	case releases.Pending:
	}
	if len(run.Results) == 0 && run.Status == releases.Pending {
		return nil
	}
	for _, deployment := range run.Plan.Deployments {
		placement, exists := state.Placements[deployment.PlacementID]
		if !exists {
			continue
		}
		active := servingRevision(placement)
		if err := db.queries.SaveReleasePlacement(ctx, sqlgen.SaveReleasePlacementParams{
			OrgID: args.OrgID, ProjectID: args.ProjectID, EnvironmentID: args.EnvironmentID, ApplicationID: args.ApplicationID,
			PlacementID: postgresID(deployment.PlacementID), ActiveRevisionID: postgresID(active),
			LastHealthyRevisionID: postgresID(placement.LastHealthy.ID),
		}); err != nil {
			return databaseError("could not project release placement progress", err)
		}
	}
	allActive := work.ID{}
	allPrevious := work.ID{}
	if !state.Mixed() && len(run.Plan.Deployments) > 0 {
		first := state.Placements[run.Plan.Deployments[0].PlacementID]
		allActive, allPrevious = servingRevision(first), first.PreviousHealthy.ID
		for _, deployment := range run.Plan.Deployments[1:] {
			placement := state.Placements[deployment.PlacementID]
			if servingRevision(placement) != allActive {
				allActive = work.ID{}
			}
			if placement.PreviousHealthy.ID != allPrevious {
				allPrevious = work.ID{}
			}
		}
	}
	count, err := db.queries.RecordReleaseProgress(ctx, sqlgen.RecordReleaseProgressParams{
		OrgID: args.OrgID, ID: args.ID, ActiveRevisionID: postgresID(allActive), PreviousHealthyRevisionID: postgresID(allPrevious),
		ObservedGeneration: generation, Phase: phase,
	})
	if err := affected("could not project release progress", count, err); err != nil {
		return err
	}
	return db.projectRolloutOperation(ctx, args, run)
}

func (db *tenantTx) projectRolloutOperation(ctx context.Context, args sqlgen.VerifyRolloutReleaseParams, run *releases.Run) error {
	phase, reason, terminal := rolloutOperationStatus(run)
	count, err := db.queries.SyncRolloutOperation(ctx, sqlgen.SyncRolloutOperationParams{
		OrgID: args.OrgID, ID: args.ID, Phase: string(phase), Reason: pgtype.Text{String: reason, Valid: reason != ""}, Terminal: terminal,
	})
	if err != nil || !terminal || count != 1 {
		return databaseError("could not project rollout operation", err)
	}
	return databaseError("could not audit scale settlement", db.queries.AuditLiveScaleSettlement(ctx,
		sqlgen.AuditLiveScaleSettlementParams{OrgID: args.OrgID, ID: args.ID}))
}

func rolloutOperationStatus(run *releases.Run) (model.OperationPhase, string, bool) {
	phase, reason, terminal := model.OperationPrepare, "", false
	switch run.Status {
	case releases.Successful:
		phase, terminal = model.OperationSucceeded, true
	case releases.Unsuccessful:
		phase, terminal = model.OperationFailed, true
	case releases.PartiallyApplied:
		phase, terminal = model.OperationPartiallyApplied, true
	case releases.EffectUnknown:
		phase, reason = model.OperationHeld, string(model.ReasonResultUnknown)
	case releases.Pending:
		// A run that retires its failed candidate keeps the failed stage as its
		// phase. The retirement shows in the step history, not as a Drain.
		if len(run.Results) > 0 {
			phase = operationPhase(run.Results[len(run.Results)-1].Token.Phase)
		}
	}
	return phase, reason, terminal
}

func operationPhase(phase releases.Phase) model.OperationPhase {
	switch phase {
	case releases.Prepare:
		return model.OperationPrepare
	case releases.Verify, releases.VerifyServing:
		return model.OperationVerify
	case releases.Shift, releases.RestoreSelector, releases.Restore:
		return model.OperationShift
	case releases.Drain, releases.Retire:
		return model.OperationDrain
	default:
		return model.OperationQueued
	}
}

func (db *tenantTx) projectRolloutTargets(ctx context.Context, args sqlgen.VerifyRolloutReleaseParams, state releases.State, generation int64) error {
	run := state.Run
	for _, item := range run.Progress {
		if item.ObservedAt.IsZero() {
			continue
		}
		target := state.Placements[item.PlacementID].Targets[item.Target.TargetID]
		applied := target.AppliedOrdinal
		if target.Serving.ID == (work.ID{}) {
			applied = 0
		}
		if applied > math.MaxInt64 {
			return errcode.RUN002
		}
		if err := db.queries.SaveReleaseTarget(ctx, sqlgen.SaveReleaseTargetParams{
			OrgID: args.OrgID, ProjectID: args.ProjectID, EnvironmentID: args.EnvironmentID, ApplicationID: args.ApplicationID,
			ReleaseID: args.ID, PlacementID: postgresID(item.PlacementID), TargetID: postgresID(item.Target.TargetID),
			ServingRevisionID: postgresID(target.Serving.ID), Phase: targetPhase(item, run.Plan.Restart), ObservedAt: timestamp(item.ObservedAt),
			ObservedGeneration: generation, AppliedRestartOrdinal: int64(applied),
		}); err != nil {
			return databaseError("could not project release target progress", err)
		}
	}
	return nil
}

func servingRevision(p releases.PlacementState) work.ID {
	var id work.ID
	for _, target := range p.Targets {
		if target.Serving.ID == (work.ID{}) || (id != (work.ID{}) && id != target.Serving.ID) {
			return work.ID{}
		}
		id = target.Serving.ID
	}
	return id
}

func targetPhase(item releases.TargetProgress, restart bool) string {
	if item.Effect == releases.Failed {
		return "Failed"
	}
	switch item.Phase {
	case releases.Prepare:
		if restart && item.Target.Kind == work.RuntimeKubernetes && item.Effect == releases.Succeeded {
			return "Ready"
		}
		return "Prepare"
	case releases.Verify, releases.VerifyServing:
		return "Verify"
	case releases.Shift, releases.RestoreSelector, releases.Restore:
		return "Shift"
	case releases.Drain:
		if item.Target.Kind == work.RuntimeDocker && item.Effect == releases.Succeeded {
			return "Ready"
		}
		return "Drain"
	case releases.Retire:
		if item.Effect == releases.Succeeded {
			return "Ready"
		}
		return "Drain"
	default:
		return "Pending"
	}
}
