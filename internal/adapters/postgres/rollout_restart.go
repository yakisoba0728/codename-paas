package postgres

import (
	"context"
	"encoding/json"
	"math"
	"slices"

	"github.com/codename-dev/codename/internal/domain/plans/deploy"
	"github.com/codename-dev/codename/internal/domain/releases"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/jackc/pgx/v5/pgtype"
)

func (db *tenantTx) readRestartApproval(ctx context.Context, ref model.ScopeRef, app, operation work.ID) (deploy.RestartReview, error) {
	row, err := db.loadScopedDeployment(ctx, sqlgen.LoadScopedHeldDeploymentParams{
		OrgID: db.org(), ID: postgresID(operation), InstallationID: postgresID(ref.InstallationID),
		ProjectID: postgresID(ref.ProjectID), EnvironmentID: postgresID(ref.EnvironmentID),
	})
	if err != nil {
		return deploy.RestartReview{}, lookupError(err)
	}
	var reviews []deploy.RestartReview
	if !row.AppliedReview || row.SubjectID.Bytes != app || row.ReleaseID.Valid || row.Action != string(deploy.RestartAction) ||
		row.PrincipalRevoked || (row.ActorKind == "ai" && row.AiWriteDisabled) || row.AcceptedPolicy != row.CurrentPolicy ||
		json.Unmarshal(row.SanitizedDiff, &reviews) != nil || len(reviews) != 1 || len(reviews[0].Changes) == 0 {
		return deploy.RestartReview{}, errcode.PLAN003
	}
	return reviews[0], nil
}

func (db *tenantTx) approvedRestartRollout(ctx context.Context, ref model.ScopeRef, app, operation work.ID) (releases.Plan, error) {
	review, err := db.readRestartApproval(ctx, ref, app, operation)
	if err != nil {
		return releases.Plan{}, err
	}
	state, err := db.readRollout(ctx, rolloutPosition(ref, app))
	if err != nil {
		return releases.Plan{}, err
	}
	if state.Run == nil || state.Run.Plan.Generation >= math.MaxInt64 || state.Run.Plan.Fence >= math.MaxInt64 {
		return releases.Plan{}, errcode.PLAN003
	}
	if state.Run.Plan.OperationID == operation {
		return state.Run.Plan, nil
	}
	result := releases.Plan{OperationID: operation, Restart: true, Generation: state.Run.Plan.Generation + 1, Fence: state.Run.Plan.Fence + 1}
	for _, change := range review.Changes {
		placement := state.Placements[change.Placement]
		target := placement.Targets[change.Target]
		if target.AppliedOrdinal != change.Before || target.Serving.ID != change.Revision ||
			target.Target.Ref.TargetID != change.Target {
			return releases.Plan{}, errcode.PLAN003
		}
		n := len(result.Deployments)
		if n == 0 || result.Deployments[n-1].PlacementID != change.Placement {
			result.Deployments = append(result.Deployments, releases.Deployment{PlacementID: change.Placement,
				Revision: target.Serving, RestartOrdinal: change.After})
			n++
		}
		entry := &result.Deployments[n-1]
		if entry.Revision != target.Serving || entry.RestartOrdinal != change.After {
			return releases.Plan{}, errcode.PLAN003
		}
		entry.Targets = append(entry.Targets, target.Target)
	}
	return result, nil
}

func (db *tenantTx) projectRestartRollout(ctx context.Context, app work.ID, state releases.State) error {
	run := state.Run
	ref := db.session.scope.Ref()
	review, err := db.readRestartApproval(ctx, ref, app, run.Plan.OperationID)
	if err != nil {
		return err
	}
	rows, err := db.queries.ReadRestartTargets(ctx, sqlgen.ReadRestartTargetsParams{
		OrgID: db.org(), ProjectID: postgresID(ref.ProjectID), EnvironmentID: postgresID(ref.EnvironmentID), ApplicationID: postgresID(app),
	})
	if err != nil {
		return databaseError("could not read active restart targets", err)
	}
	for _, item := range run.Progress {
		approved := slices.IndexFunc(review.Changes, func(change deploy.RestartChange) bool {
			return change.Target == item.Target.TargetID && change.Placement == item.PlacementID
		})
		if approved < 0 {
			return errcode.PLAN003
		}
		target := state.Placements[item.PlacementID].Targets[item.Target.TargetID]
		change := review.Changes[approved]
		if item.ObservedAt.IsZero() || target.AppliedOrdinal != change.After {
			continue
		}
		if err := db.recordRolloutRestart(ctx, app, rows, item, change, run.Plan.Generation); err != nil {
			return err
		}
	}
	if len(run.Results) == 0 {
		return nil
	}
	phase, reason, terminal := rolloutOperationStatus(run)
	count, err := db.queries.SyncRestartOperation(ctx, sqlgen.SyncRestartOperationParams{OrgID: db.org(), ID: postgresID(run.Plan.OperationID),
		Phase: string(phase), Reason: pgtype.Text{String: reason, Valid: reason != ""}, Terminal: terminal})
	return affected("could not record restart operation phase", count, err)
}

func (db *tenantTx) recordRolloutRestart(ctx context.Context, app work.ID, rows []sqlgen.ReadRestartTargetsRow,
	item releases.TargetProgress, approved deploy.RestartChange, generation work.Generation) error {
	i := slices.IndexFunc(rows, func(row sqlgen.ReadRestartTargetsRow) bool {
		return row.PlacementID.Bytes == item.PlacementID && row.TargetID.Bytes == item.Target.TargetID
	})
	if i < 0 || generation > math.MaxInt64 {
		return errcode.PLAN003
	}
	row := rows[i]
	if row.ServingRevisionID.Bytes != approved.Revision || unsignedCounter(row.PIssuedRestartOrdinal) != approved.After {
		return errcode.PLAN003
	}
	if unsignedCounter(row.StAppliedRestartOrdinal) == approved.After {
		return nil
	}
	return db.store.RecordRestartOrdinal(ctx, db, RestartObservation{Application: app, Placement: item.PlacementID,
		Release: row.ReleaseID.Bytes, Target: item.Target.TargetID, Revision: approved.Revision,
		Previous: approved.Before, Ordinal: approved.After, Generation: generation, ObservedAt: item.ObservedAt})
}

func (db *tenantTx) recordRestartPrepareReceipt(ctx context.Context, app work.ID, cmd releases.Command,
	result releases.Result, generation work.Generation) error {
	ref := db.session.scope.Ref()
	review, err := db.readRestartApproval(ctx, ref, app, cmd.Token.OperationID)
	if err != nil {
		return err
	}
	target := cmd.Token.Target
	i := slices.IndexFunc(review.Changes, func(change deploy.RestartChange) bool {
		return change.Target == target.TargetID && change.Placement == cmd.PlacementID &&
			change.Revision == cmd.Desired.ID && change.After == cmd.Ordinal && change.Before == cmd.PreviousOrdinal
	})
	if i < 0 {
		return errcode.AGENT003
	}
	rows, err := db.queries.ReadRestartTargets(ctx, sqlgen.ReadRestartTargetsParams{
		OrgID: db.org(), ProjectID: postgresID(ref.ProjectID), EnvironmentID: postgresID(ref.EnvironmentID), ApplicationID: postgresID(app),
	})
	if err != nil {
		return databaseError("could not match restart receipt to a serving target", err)
	}
	return db.recordRolloutRestart(ctx, app, rows, releases.TargetProgress{
		PlacementID: cmd.PlacementID, Target: target, ObservedAt: result.ObservedAt,
	}, review.Changes[i], generation)
}
