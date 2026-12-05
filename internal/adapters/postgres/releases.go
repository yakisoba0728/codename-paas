package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"

	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/domain/plans/deploy"
	"github.com/codename-dev/codename/internal/domain/policy"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

var _ ports.ReleaseReader = (*Store)(nil)

func (store *Store) readReleaseHistory(ctx context.Context, query ports.ReleaseQuery, read func(*sqlgen.Queries, sqlgen.ReadReleasesParams) error) error {
	if store.role != API || query.Scope.Kind() != work.ScopeEnvironment ||
		query.Application == (ports.ID{}) || query.AsOf.IsZero() || query.Limit < 1 || query.Limit > 101 ||
		(query.Before == (ports.ID{})) != query.BeforeTime.IsZero() {
		return errcode.REQ006
	}
	ref := query.Scope.Ref()
	params := sqlgen.ReadReleasesParams{
		OrgID: postgresID(ref.OrganizationID), ProjectID: postgresID(ref.ProjectID),
		EnvironmentID: postgresID(ref.EnvironmentID), ApplicationID: postgresID(query.Application),
		RowID: postgresID(query.ID), AsOf: timestamp(query.AsOf), BeforeTime: timestamp(query.BeforeTime),
		BeforeID: postgresID(query.Before), PageLimit: query.Limit,
	}
	options := pgx.TxOptions{AccessMode: pgx.ReadOnly, IsoLevel: pgx.RepeatableRead}
	return store.inScopedTx(ctx, query.Scope, options, false, func(ctx context.Context, txn ports.TenantTx) error {
		queries := txn.(*tenantTx).queries
		exists, err := queries.ReleaseApplicationExists(ctx, sqlgen.ReleaseApplicationExistsParams{
			OrgID: params.OrgID, ProjectID: params.ProjectID, EnvironmentID: params.EnvironmentID, ID: params.ApplicationID,
		})
		if err != nil {
			return databaseError("could not read application for release history", err)
		}
		if !exists {
			return errcode.RES001
		}
		return read(queries, params)
	})
}

func (store *Store) Revisions(ctx context.Context, query ports.ReleaseQuery) ([]ports.RevisionRecord, error) {
	var result []ports.RevisionRecord
	err := store.readReleaseHistory(ctx, query, func(queries *sqlgen.Queries, params sqlgen.ReadReleasesParams) error {
		rows, err := queries.ReadRevisions(ctx, sqlgen.ReadRevisionsParams(params))
		if err != nil {
			return databaseError("could not read revisions", err)
		}
		result = make([]ports.RevisionRecord, 0, len(rows))
		for _, row := range rows {
			record := ports.RevisionRecord{
				ID: row.ID.Bytes, Digest: row.SpecDigest, CreatedAt: row.CreatedAt.Time.UTC(),
				Artifacts: postgresIDs(row.Artifacts), Secrets: postgresIDs(row.Secrets),
			}
			if row.SourceSha.Valid {
				record.SourceSHA = new(row.SourceSha.String)
			}
			result = append(result, record)
		}
		return nil
	})
	return result, err
}

func (store *Store) Releases(ctx context.Context, query ports.ReleaseQuery) ([]ports.ReleaseRecord, error) {
	var result []ports.ReleaseRecord
	err := store.readReleaseHistory(ctx, query, func(queries *sqlgen.Queries, params sqlgen.ReadReleasesParams) error {
		rows, err := queries.ReadReleases(ctx, params)
		if err != nil {
			return databaseError("could not read releases", err)
		}
		result = make([]ports.ReleaseRecord, 0, len(rows))
		for _, row := range rows {
			record := ports.ReleaseRecord{
				ID: row.ID.Bytes, Revision: row.RevisionID.Bytes, Generation: row.Generation,
				ObservedGeneration: row.ObservedGeneration, Phase: row.Phase, CreatedAt: row.CreatedAt.Time.UTC(),
			}
			if err := readReleaseProgress(ctx, queries, params.OrgID, row.ID, &record); err != nil {
				return err
			}
			result = append(result, record)
		}
		return nil
	})
	return result, err
}

func readReleaseProgress(ctx context.Context, queries *sqlgen.Queries, org, id pgtype.UUID, record *ports.ReleaseRecord) error {
	placements, err := queries.ReadReleasePlacements(ctx, sqlgen.ReadReleasePlacementsParams{OrgID: org, ReleaseID: id})
	if err != nil {
		return databaseError("could not read release placements", err)
	}
	for _, row := range placements {
		record.Placements = append(record.Placements, ports.ReleasePlacementRecord{
			ID: row.PlacementID.Bytes, Active: row.ActiveRevisionID.Bytes, LastHealthy: row.LastHealthyRevisionID.Bytes,
		})
	}
	targets, err := queries.ReadReleaseTargets(ctx, sqlgen.ReadReleaseTargetsParams{OrgID: org, ReleaseID: id})
	if err != nil {
		return databaseError("could not read release targets", err)
	}
	for _, row := range targets {
		record.Targets = append(record.Targets, ports.ReleaseTargetRecord{
			ID: row.TargetID.Bytes, Revision: row.ServingRevisionID.Bytes, Phase: row.Phase, ObservedAt: row.ObservedAt.Time.UTC(),
		})
	}
	return nil
}

func (s *Store) ReleaseOperation(ctx context.Context, installation ports.ID, actor ports.Principal,
	id ports.OperationID) (ports.ReleaseOperation, error) {
	if s.role != API || !actor.Valid() || id == (ports.OperationID{}) {
		return ports.ReleaseOperation{}, errcode.RES001
	}
	var result ports.ReleaseOperation
	err := s.inTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		q := sqlgen.New(tx)
		target := postgresID(ports.ID(id))
		if err := q.BindObjectIndex(ctx, target); err != nil {
			return databaseError("could not bind operation lookup", err)
		}
		org, err := q.ReleaseOperationOrganization(ctx, target)
		if errors.Is(err, pgx.ErrNoRows) {
			return errcode.RES001
		}
		if err != nil {
			return databaseError("could not locate release operation", err)
		}
		ports.ObserveAuditOrganization(ctx, org.Bytes)
		if err := q.SetTenantScope(ctx, sqlgen.SetTenantScopeParams{OrgID: org, SubjectID: postgresID(ports.ID(actor.ID()))}); err != nil {
			return databaseError("could not bind release operation scope", err)
		}
		row, err := q.ReadReleaseOperation(ctx, sqlgen.ReadReleaseOperationParams{
			OrgID: org, ID: target, InstallationID: postgresID(installation), ActorID: postgresID(work.ID(actor.ID())),
		})
		if errors.Is(err, pgx.ErrNoRows) {
			return errcode.RES001
		}
		if err != nil {
			return databaseError("could not read release operation", err)
		}
		result, err = operationView(actor, id, installation, org.Bytes, row)
		return err
	})
	return result, err
}

func operationView(actor ports.Principal, operation ports.OperationID, install, org ports.ID, row sqlgen.ReadReleaseOperationRow) (ports.ReleaseOperation, error) {
	ref := model.ScopeRef{InstallationID: install, OrganizationID: org, ProjectID: row.ProjectID.Bytes, EnvironmentID: row.EnvironmentID.Bytes}
	scope, err := model.NewTenantScope(actor, scopeKind(ref), ref)
	if err != nil {
		return ports.ReleaseOperation{}, errcode.RES001
	}
	result := ports.ReleaseOperation{
		Scope: scope, Subject: presentedSupplySubject(model.Action(row.Action), row.SubjectID.Bytes, org), SubjectKind: row.SubjectKind, Release: row.ReleaseID.Bytes, CreatedAt: row.CreatedAt.Time,
		Operation: model.Operation{
			ID: operation, PlanID: row.PlanID.Bytes, Scope: ref, Action: model.Action(row.Action), Generation: 1,
			Status: model.PhaseChange{Phase: model.OperationPhase(row.OPhase), Reason: model.OperationReason(row.Reason.String)},
		},
	}
	if row.FinishedAt.Valid {
		result.FinishedAt = new(row.FinishedAt.Time)
	}
	if row.FailureClass.Valid {
		result.Failure = new(row.FailureClass.String)
	}
	return result, nil
}

func (store *Store) PlanScope(ctx context.Context, installation work.ID, actor ports.Principal, id model.PlanID) (ports.TenantScope, error) {
	if store.role != API || !actor.Valid() || id == (model.PlanID{}) {
		return ports.TenantScope{}, errcode.RES001
	}
	var scope ports.TenantScope
	err := store.inTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		q := sqlgen.New(tx)
		if err := q.BindObjectIndex(ctx, postgresID(work.ID(id))); err != nil {
			return databaseError("could not bind plan lookup", err)
		}
		org, err := q.PlanOrganization(ctx, postgresID(work.ID(id)))
		if errors.Is(err, pgx.ErrNoRows) {
			return errcode.RES001
		}
		if err != nil {
			return databaseError("could not locate plan organization", err)
		}
		ports.ObserveAuditOrganization(ctx, org.Bytes)
		if err := q.SetTenantScope(ctx, sqlgen.SetTenantScopeParams{
			OrgID: org, SubjectID: postgresID(work.ID(actor.ID())),
		}); err != nil {
			return databaseError("could not bind plan scope", err)
		}
		parent, err := q.PlanParentScope(ctx, sqlgen.PlanParentScopeParams{
			OrgID: org, ID: postgresID(work.ID(id)), ActorID: postgresID(work.ID(actor.ID())),
		})
		if errors.Is(err, pgx.ErrNoRows) {
			return errcode.RES001
		}
		if err != nil {
			return databaseError("could not locate scoped plan", err)
		}
		kind := work.ScopeOrganization
		switch {
		case parent.EnvironmentID.Valid:
			kind = work.ScopeEnvironment
		case parent.ProjectID.Valid:
			kind = work.ScopeProject
		}
		scope, err = model.NewTenantScope(actor, kind, model.ScopeRef{
			InstallationID: installation, OrganizationID: org.Bytes, ProjectID: parent.ProjectID.Bytes, EnvironmentID: parent.EnvironmentID.Bytes,
		})
		return err
	})
	return scope, err
}

func (store *Store) PlanDisplay(ctx context.Context, scope ports.TenantScope, plan model.ChangePlan) (ports.PlanPresentation, error) {
	if store.role != API || scope.Ref() != plan.Scope || scope.Subject().ID() != plan.Subject {
		return ports.PlanPresentation{}, errcode.RES001
	}
	var output ports.PlanPresentation
	err := store.InTenantTx(ctx, scope, ports.ReadOnly, func(ctx context.Context, tx ports.TenantTx) error {
		row, err := tx.(*tenantTx).queries.PlanPresentation(ctx, sqlgen.PlanPresentationParams{
			OrgID: postgresID(plan.Scope.OrganizationID), ID: postgresID(work.ID(plan.ID)),
			ActorID: postgresID(work.ID(plan.Subject)), Digest: plan.Digest[:],
		})
		if errors.Is(err, pgx.ErrNoRows) {
			return errcode.RES001
		}
		if err != nil {
			return databaseError("could not read plan presentation", err)
		}
		output = ports.PlanPresentation{
			Subject: row.SubjectID.Bytes, SubjectKind: row.SubjectKind, SubjectName: row.SubjectName,
			StaleReason: row.StaleReason.String, StaleAt: row.StaleAt.Time, CreatedAt: row.CreatedAt.Time, Impact: row.Impact,
			Operation: row.OperationID.Bytes, Release: row.ReleaseID.Bytes, Approval: row.ApprovalID.Bytes,
			FreshMFA: applyFreshMFA(plan, row.TypedInput),
		}
		output.Subject = presentedSupplySubject(plan.Action, output.Subject, plan.Scope.OrganizationID)
		output.Differences, err = presentPlanDiff(plan.Action, row.SanitizedDiff)
		if err == nil && plan.Action == "planRouteSet" {
			err = readRoutePlanChallenge(ctx, tx.(*tenantTx), plan.ID, &output)
		}
		return err
	})
	return output, err
}

// applyFreshMFA reports whether applying the plan asks its author, when a person, to prove fresh MFA. It follows the
// grounds the plan's authorization uses: the action's rule and the plan's irreversibility, the deployment evidence
// rule, and the hierarchy input.
func applyFreshMFA(plan model.ChangePlan, input []byte) bool {
	if policy.HumanFreshMFA(plan.Action, plan.Irreversible) || deploy.RequiresApplyMFA(plan.Action) {
		return true
	}
	if hierarchySubject(plan.Action) == "" {
		return false
	}
	decoded, err := decodeHierarchyInput(plan.Action, input)
	return err == nil && hierarchyFreshMFA(plan.Action, decoded)
}

func presentPlanDiff(action model.Action, raw []byte) ([]ports.PlanDifferenceRecord, error) {
	if action == deploy.ScaleAction {
		var live []storedDeployment
		if json.Unmarshal(raw, &live) == nil && len(live) == 1 && len(live[0].Differences) != 0 {
			return live[0].Differences, nil
		}
	}
	switch {
	case reviewedPlanDifference(action):
		return readPlanDifferences(raw, ports.IsSupplyPlan(action) || action == model.PlanTransitionAdoption)
	case action == deploy.RestartAction:
		return presentRestartDiff(raw)
	case action == deploy.ResolveHeldAction:
		var reviewed []deploymentHold
		if json.Unmarshal(raw, &reviewed) != nil || len(reviewed) != 1 {
			return nil, errcode.PLATFORM001
		}
		hold := reviewed[0]
		var differences []ports.PlanDifferenceRecord
		if hold.Approved.Risk != "" || hold.Current.Risk != "" {
			differences = append(differences, ports.PlanDifferenceRecord{Component: "step-risk", Change: "replace",
				Before: string(hold.Approved.Risk), After: string(hold.Current.Risk)})
		}
		if hold.Review != "" {
			differences = append(differences, ports.PlanDifferenceRecord{Component: "held-evidence", Change: "add", After: hold.Review})
		}
		return differences, nil
	case IsBackupJob(action):
		return presentBackupJobDiff(action, raw)
	default:
		var review []storedDeployment
		if err := json.Unmarshal(raw, &review); err != nil {
			return nil, errcode.PLATFORM001
		}
		if len(review) != 1 {
			return nil, nil
		}
		result := make([]ports.PlanDifferenceRecord, 0, len(review[0].Review.Changes))
		for _, change := range review[0].Review.Changes {
			result = append(result, ports.PlanDifferenceRecord{
				Component: string(change.Component), Reference: change.Reference, Change: string(change.Kind),
			})
		}
		return result, nil
	}
}

func presentBackupJobDiff(action model.Action, raw []byte) ([]ports.PlanDifferenceRecord, error) {
	var reviewed []backupJobReview
	if json.Unmarshal(raw, &reviewed) != nil || len(reviewed) != 1 {
		return nil, errcode.PLATFORM001
	}
	review := reviewed[0]
	if action == BackupCreateAction {
		return []ports.PlanDifferenceRecord{{Component: "backups", Reference: review.Policy, Change: "add",
			After: review.Destination.String()}}, nil
	}
	return []ports.PlanDifferenceRecord{{Component: "backups", Reference: review.Backup, Change: "replace",
		After: "sha256:" + review.Artifact.String()}}, nil
}

func presentRestartDiff(raw []byte) ([]ports.PlanDifferenceRecord, error) {
	var restart []deploy.RestartReview
	if json.Unmarshal(raw, &restart) != nil || len(restart) != 1 || len(restart[0].Changes) == 0 {
		return nil, errcode.PLATFORM001
	}
	result := make([]ports.PlanDifferenceRecord, 0, len(restart[0].Changes))
	for _, change := range restart[0].Changes {
		result = append(result, ports.PlanDifferenceRecord{
			Component: "restart-ordinal/" + change.Placement.String(), Reference: change.Target, Change: "replace",
			Before: strconv.FormatUint(change.Before, 10), After: strconv.FormatUint(change.After, 10),
		})
	}
	return result, nil
}

func (s *Store) ReleaseApprovals(ctx context.Context, query ports.ReleaseQuery) ([]ports.ReleaseApprovalRecord, error) {
	scope := query.Scope
	if s.role != API || scope.Kind() != work.ScopeOrganization || scope.Subject().Kind() != model.SubjectHuman ||
		query.Limit < 1 || query.Limit > 101 || query.AsOf.IsZero() {
		return nil, ErrTenantScope
	}
	var result []ports.ReleaseApprovalRecord
	err := s.InTenantTx(ctx, scope, ports.ReadOnly, func(ctx context.Context, tx ports.TenantTx) error {
		ref := scope.Ref()
		rows, err := tx.(*tenantTx).queries.ReadReleaseApproval(ctx, sqlgen.ReadReleaseApprovalParams{
			OrgID: postgresID(ref.OrganizationID), InstallationID: postgresID(ref.InstallationID),
			ActorID: postgresID(work.ID(scope.Subject().ID())), ID: postgresID(query.ID), AsOf: timestamp(query.AsOf),
			BeforeTime: timestamp(query.BeforeTime), BeforeID: postgresID(query.Before), PageLimit: query.Limit,
		})
		if err != nil {
			return databaseError("could not read scoped release approvals", err)
		}
		result = make([]ports.ReleaseApprovalRecord, 0, len(rows))
		for _, row := range rows {
			if len(row.APlanDigest) != len(work.Digest{}) {
				return errcode.PLATFORM001
			}
			item := ports.ReleaseApprovalRecord{
				ID: row.ID.Bytes, Plan: row.PlanID.Bytes, Digest: work.Digest(row.APlanDigest),
				Project: row.ProjectID.Bytes, Environment: row.EnvironmentID.Bytes, CreatedAt: row.CreatedAt.Time,
				ExpiresAt: row.ExpiresAt.Time, DecidedBy: row.DecidedBy.Bytes, Phase: row.APhase,
			}
			if row.DecidedAt.Valid {
				item.DecidedAt = new(row.DecidedAt.Time)
			}
			result = append(result, item)
		}
		return nil
	})
	return result, err
}

func affected(message string, count int64, err error) error {
	if err != nil {
		return databaseError(message, err)
	}
	return requireWrite(count, nil)
}

func readRoutePlanChallenge(ctx context.Context, tx *tenantTx, id model.PlanID, out *ports.PlanPresentation) error {
	row, err := tx.queries.ReadPlanRouteChallenge(ctx, sqlgen.ReadPlanRouteChallengeParams{
		OrgID: tx.org(), ID: postgresID(work.ID(id)),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return databaseError("could not read route plan ownership proof", err)
	}
	out.OwnershipHost, out.OwnershipTXT = row.Host, ports.PendingTXT{Value: row.Token, ExpiresAt: row.ExpiresAt.Time}
	return nil
}

// ApprovalOrganizations locates eligible organizations through the caller's
// own membership view. Each approval is then resolved in its tenant scope.
func (s *Store) ApprovalOrganizations(ctx context.Context, install work.ID, actor ports.Principal) ([]work.ID, error) {
	if s.role != API || actor.Kind() != model.SubjectHuman || install == (work.ID{}) {
		return nil, errcode.RES001
	}
	var result []work.ID
	err := s.inTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		q := sqlgen.New(tx)
		user := postgresID(work.ID(actor.ID()))
		if err := q.SetTenantScope(ctx, sqlgen.SetTenantScopeParams{SubjectID: user}); err != nil {
			return databaseError("could not bind approval membership lookup", err)
		}
		organizations, err := q.OwnApprovalOrganizations(ctx, user)
		for _, organization := range organizations {
			result = append(result, organization.Bytes)
		}
		return databaseError("could not locate approval memberships", err)
	})
	return result, err
}

func reviewedPlanDifference(action model.Action) bool {
	return ports.IsSupplyPlan(action) || action == model.PlanTransitionAdoption || hierarchySubject(action) != "" ||
		model.FleetPlan(action) || IsBackupConfiguration(action) || plans.EdgeConfiguration(action)
}

func readPlanDifferences(raw []byte, singleton bool) ([]ports.PlanDifferenceRecord, error) {
	var differences []ports.PlanDifferenceRecord
	if json.Unmarshal(raw, &differences) != nil || (singleton && len(differences) != 1) {
		return nil, errcode.PLATFORM001
	}
	return differences, nil
}
