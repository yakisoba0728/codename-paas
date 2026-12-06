package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/domain/policy"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5/pgconn"
)

type HierarchyActions struct{}

type hierarchyInput struct {
	BaseGeneration work.Generation `json:"baseGeneration"`
	Name           string          `json:"name"`
	Protected      *bool           `json:"protected"`
	Policy         *struct {
		Protected         bool     `json:"protected"`
		MutableKeys       []string `json:"mutableKeys"`
		ConfirmationRisks []string `json:"confirmationTokenRisks"`
	} `json:"aiPolicy"`
	Placement work.ID `json:"placementRef"`
	Replicas  int32   `json:"replicas"`
}

func (HierarchyActions) Lookup(action model.Action) (ports.PlanHandler, bool) {
	if hierarchySubject(action) == "" {
		return nil, false
	}
	return applyHierarchy, true
}

func (h HierarchyActions) CompletesInTransaction(transaction ports.TenantTx, action model.Action) bool {
	_, ok := h.Lookup(action)
	if !ok {
		return false
	}
	tx, ok := transaction.(*tenantTx)
	if !ok {
		return false
	}
	return tx.hierarchyReview == nil || !tx.hierarchyReview.liveScale
}

func hierarchySubject(action model.Action) string {
	switch string(action) {
	case "planProjectCreate":
		return "Organization"
	case "planEnvironmentCreate":
		return "Project"
	case "planEnvironmentAIPolicy":
		return "Environment"
	case "planAppDelete", "planAppScale":
		return "Application"
	case "planOperationCancel":
		return "Operation"
	default:
		return ""
	}
}

// hierarchyFreshMFA reports whether applying a hierarchy plan asks its author for fresh MFA beyond the action's
// rule: creating an environment without protection does.
func hierarchyFreshMFA(action model.Action, input hierarchyInput) bool {
	return action == "planEnvironmentCreate" && input.Protected != nil && !*input.Protected
}

func (HierarchyActions) Evaluate(ctx context.Context, transaction ports.TenantTx, action model.Action,
	resource ports.ScopedResource, raw json.RawMessage) (PlanEvaluation, error) {
	tx, err := hierarchyTx(transaction, resource.Scope)
	if err != nil {
		return PlanEvaluation{}, err
	}
	input, err := decodeHierarchyInput(action, raw)
	if err != nil {
		return PlanEvaluation{}, err
	}
	rule, _ := policy.Lookup(action)
	evaluation := PlanEvaluation{Resource: resource, Risk: rule.Risk}
	fingerprint := hierarchyFingerprint{Input: input}
	evaluation.Changes = []plans.ChangeUnit{{Target: resource.Resource.ID, Transition: action}}
	err = reviewHierarchy(ctx, tx, action, input, &evaluation, &fingerprint)
	if err != nil {
		return PlanEvaluation{}, err
	}
	evaluation.Resource.Resource.Generation = fingerprint.Generation
	tx.hierarchyReview = &hierarchyReview{base: input.BaseGeneration, blocked: fingerprint.Blocked, liveScale: fingerprint.LiveReview != (work.Digest{}),
		subject: hierarchySubject(action), difference: hierarchyDifference(action, input, fingerprint, resource.Resource.ID, evaluation.SubjectName)}
	if (action == "planProjectCreate" || action == "planEnvironmentCreate") && fingerprint.Generation > 0 {
		tx.hierarchyReview.blocked = true
	}
	payload, err := json.Marshal(fingerprint)
	if err != nil {
		return PlanEvaluation{}, err
	}
	evaluation.DiffDigest = sha256.Sum256(payload)
	return evaluation, nil
}

type hierarchyReview struct {
	base       work.Generation
	blocked    bool
	subject    string
	liveScale  bool
	difference ports.PlanDifferenceRecord
}

func (r hierarchyReview) presentation(plan model.ChangePlan) ([]byte, string, string, error) {
	switch {
	case r.base != plan.BaseGeneration:
		return nil, "", "", errcode.PLAN003
	case r.blocked:
		return nil, "", "", errcode.REQ006
	}
	body, err := json.Marshal([]ports.PlanDifferenceRecord{r.difference})
	return body, r.subject, "instant", err
}

type hierarchyFingerprint struct {
	Input                           hierarchyInput
	Generation, PlacementGeneration work.Generation
	Replicas                        int32
	Blocked                         bool
	CancelPhase                     model.OperationPhase `json:",omitempty"`
	CancelStarted                   bool                 `json:",omitempty"`
	LiveReview                      work.Digest          `json:",omitzero"`
}

func decodeHierarchyInput(action model.Action, raw json.RawMessage) (hierarchyInput, error) {
	var input hierarchyInput
	if err := json.Unmarshal(raw, &input); err != nil {
		return input, errcode.REQ006
	}
	switch string(action) {
	case "planProjectCreate", "planEnvironmentCreate":
		name, err := validate.DNSName(input.Name)
		if err != nil || name != input.Name || len(name) > 63 || strings.Contains(name, ".") || input.BaseGeneration != 0 {
			return input, errcode.REQ006
		}
	case "planEnvironmentAIPolicy":
		if input.Policy == nil {
			return input, errcode.REQ006
		}
	case "planAppScale":
		if input.Placement == (work.ID{}) || input.Replicas < 0 || input.Replicas > 100 {
			return input, errcode.REQ006
		}
	}
	return input, nil
}

func reviewHierarchy(ctx context.Context, tx *tenantTx, action model.Action, input hierarchyInput, evaluation *PlanEvaluation,
	fingerprint *hierarchyFingerprint) error {
	ref, target := evaluation.Resource.Scope, evaluation.Resource.Resource.ID
	switch string(action) {
	case "planProjectCreate":
		generation, err := tx.queries.HierarchyProjectNameGeneration(ctx, sqlgen.HierarchyProjectNameGenerationParams{OrgID: tx.org(), Name: input.Name})
		fingerprint.Generation = work.Generation(unsignedCounter(generation))
		if ref.OrganizationID != target || ref.ProjectID != (work.ID{}) {
			return errcode.RES001
		}
		return lookupError(err)
	case "planEnvironmentCreate":
		generation, err := tx.queries.HierarchyEnvironmentNameGeneration(ctx, sqlgen.HierarchyEnvironmentNameGenerationParams{
			OrgID: tx.org(), ProjectID: postgresID(ref.ProjectID), Name: input.Name,
		})
		fingerprint.Generation = work.Generation(unsignedCounter(generation))
		evaluation.RequireFreshMFA = hierarchyFreshMFA(action, input)
		if ref.ProjectID != target || ref.EnvironmentID != (work.ID{}) {
			return errcode.RES001
		}
		return lookupError(err)
	case "planEnvironmentAIPolicy":
		rows, err := readHierarchy(ctx, tx.queries, ports.HierarchyQuery{Scope: ref, ID: target, Kind: "Environment", Limit: 1})
		if err != nil {
			return err
		}
		if ref.EnvironmentID != target || len(rows) != 1 {
			return errcode.RES001
		}
		fingerprint.Generation = work.Generation(unsignedCounter(rows[0].Generation))
		return nil
	case "planAppDelete", "planAppScale":
		return reviewApplicationChange(ctx, tx, action, input, evaluation, fingerprint)
	case "planOperationCancel":
		return reviewCancellation(ctx, tx, target, evaluation, fingerprint)
	default:
		return errcode.AUTH002
	}
}

func reviewCancellation(ctx context.Context, tx *tenantTx, target work.ID, evaluation *PlanEvaluation, fingerprint *hierarchyFingerprint) error {
	row, err := lockHierarchyCancelTarget(ctx, tx, target)
	if err != nil {
		return err
	}
	if row.Phase == sqlgen.OperationPhaseHeld {
		return errcode.HeldCancellationConflict()
	}
	fingerprint.Generation = 1
	if row.Phase != sqlgen.OperationPhaseQueued || row.Started.Bool {
		fingerprint.CancelPhase, fingerprint.CancelStarted = model.OperationPhase(row.Phase), row.Started.Bool
	}
	fingerprint.Blocked = row.FinishedAt.Valid || row.CancelRequestedAt.Valid
	if row.ReleaseCommand || row.DataStage {
		evaluation.Risk = model.RiskChange
	}
	if row.SubjectKind == "Application" {
		evaluation.Application = row.SubjectID.Bytes
	}
	return nil
}

func reviewApplicationChange(ctx context.Context, tx *tenantTx, action model.Action, input hierarchyInput,
	evaluation *PlanEvaluation, fingerprint *hierarchyFingerprint) error {
	id := evaluation.Resource.Resource.ID
	row, err := readHierarchyPlanApplication(ctx, tx, id)
	if err != nil {
		return err
	}
	evaluation.SubjectName = row.Name
	fingerprint.Generation = work.Generation(unsignedCounter(row.Generation))
	fingerprint.Blocked = row.Deployed.Bool || row.ArchivedAt.Valid
	if action == "planAppDelete" {
		evaluation.Irreversible = true
		return nil
	}
	placement, err := tx.queries.ReadHierarchyScalePlacement(ctx, sqlgen.ReadHierarchyScalePlacementParams{
		OrgID: tx.org(), AppID: postgresID(id), PlacementID: postgresID(input.Placement),
	})
	if err != nil {
		return unknownOperation(err)
	}
	if placement.GRuntime == "kubernetes" {
		if err := tx.reviewStoredKubernetesPlacement(ctx, row.Spec, placement.Name, placement.GroupID.Bytes,
			placement.ServerPin.Valid); err != nil {
			return err
		}
	}
	if placement.GRuntime == "docker" && input.Replicas > 1 {
		if err := tx.requireReplicableRoutes(ctx, input.Placement); err != nil {
			return err
		}
	}
	fingerprint.PlacementGeneration = work.Generation(unsignedCounter(placement.Generation))
	fingerprint.Replicas = placement.DesiredReplicas
	if input.Replicas == 0 && placement.DesiredReplicas > 0 {
		evaluation.Risk = model.RiskDestructive
	}
	if !row.ArchivedAt.Valid && row.Deployed.Bool {
		if err := prepareLiveScale(ctx, tx, evaluation, fingerprint, input, placement.DesiredReplicas); err != nil {
			return err
		}
	}
	if !fingerprint.Blocked {
		if _, err := scaledSpec(row.Spec, placement.Name, input.Replicas); err != nil {
			return err
		}
	}
	return nil
}

func readHierarchyPlanApplication(ctx context.Context, tx *tenantTx, id work.ID) (sqlgen.ReadHierarchyPlanApplicationRow, error) {
	ref := tx.session.scope.Ref()
	row, err := tx.queries.ReadHierarchyPlanApplication(ctx, sqlgen.ReadHierarchyPlanApplicationParams{
		OrgID: tx.org(), ProjectID: postgresID(ref.ProjectID), EnvironmentID: postgresID(ref.EnvironmentID), AppID: postgresID(id),
	})
	return row, requiredLookupError(err)
}

func lockHierarchyCancelTarget(ctx context.Context, tx *tenantTx, id work.ID) (sqlgen.LockHierarchyCancelTargetRow, error) {
	ref := tx.session.scope.Ref()
	row, err := tx.queries.LockHierarchyCancelTarget(ctx, sqlgen.LockHierarchyCancelTargetParams{
		OrgID: tx.org(), ProjectID: postgresID(ref.ProjectID), EnvironmentID: postgresID(ref.EnvironmentID), ID: postgresID(id),
	})
	return row, requiredLookupError(err)
}

func applyHierarchy(ctx context.Context, transaction ports.TenantTx, plan model.ChangePlan) error {
	tx, err := hierarchyTx(transaction, plan.Scope)
	if err != nil {
		return err
	}
	row, err := tx.plan(ctx, plan.ID)
	if err != nil {
		return err
	}
	input, err := decodeHierarchyInput(plan.Action, row.TypedInput)
	if err != nil {
		return err
	}
	target, created := row.SubjectID, postgresID(work.ID(plan.ID))
	switch string(plan.Action) {
	case "planProjectCreate":
		err = tx.queries.InsertProject(ctx, sqlgen.InsertProjectParams{OrgID: tx.org(), ProjectID: created, Name: input.Name})
	case "planEnvironmentCreate":
		err = tx.queries.InsertHierarchyEnvironment(ctx, sqlgen.InsertHierarchyEnvironmentParams{OrgID: tx.org(),
			ProjectID: postgresID(plan.Scope.ProjectID), ID: created, Name: input.Name, Protected: input.Protected == nil || *input.Protected})
	case "planEnvironmentAIPolicy":
		return hierarchyWrite(tx.queries.UpdateHierarchyEnvironmentPolicy(ctx, sqlgen.UpdateHierarchyEnvironmentPolicyParams{
			OrgID: tx.org(), ProjectID: postgresID(plan.Scope.ProjectID), ID: target, Generation: signedStepGeneration(uint64(plan.BaseGeneration)),
			Protected: input.Policy.Protected, MutableKeys: append([]string{}, input.Policy.MutableKeys...),
			ConfirmationRisks: append([]string{}, input.Policy.ConfirmationRisks...),
		}))
	case "planAppDelete":
		if err := tx.checkApplicationPlanIdle(ctx, target.Bytes, plan.ID, false); err != nil {
			return err
		}
		if err := hierarchyWrite(tx.queries.ArchiveHierarchyApplication(ctx, sqlgen.ArchiveHierarchyApplicationParams{
			OrgID: tx.org(), AppID: target, Generation: signedStepGeneration(uint64(plan.BaseGeneration)),
		})); err != nil {
			return err
		}
		return tx.deleteDeferredGitHubBuild(ctx, target)
	case "planAppScale":
		return scaleHierarchyApplication(ctx, tx, target.Bytes, plan, input)
	case "planOperationCancel":
		return tx.requestCancellation(ctx, target.Bytes)
	default:
		return errcode.AUTH002
	}
	var constraint *pgconn.PgError
	if errors.As(err, &constraint) && constraint.Code == "23505" {
		return errcode.PLAN003
	}
	return databaseError("could not create hierarchy resource", err)
}

func hierarchyWrite(count int64, err error) error {
	if err == nil && count != 1 {
		return errcode.PLAN003
	}
	return databaseError("could not apply hierarchy plan", err)
}

func scaleHierarchyApplication(ctx context.Context, tx *tenantTx, id work.ID, plan model.ChangePlan, input hierarchyInput) error {
	if err := tx.checkApplicationPlanIdle(ctx, id, plan.ID, tx.hierarchyReview != nil && tx.hierarchyReview.liveScale); err != nil {
		return err
	}
	row, err := readHierarchyPlanApplication(ctx, tx, id)
	if err != nil {
		return err
	}
	args := sqlgen.ReadHierarchyScalePlacementParams{OrgID: tx.org(), AppID: postgresID(id), PlacementID: postgresID(input.Placement)}
	current, err := tx.queries.ReadHierarchyScalePlacement(ctx, args)
	if err != nil {
		return unknownOperation(err)
	}
	spec, err := scaledSpec(row.Spec, current.Name, input.Replicas)
	if err != nil {
		return err
	}
	if err := hierarchyWrite(tx.queries.UpdateHierarchyScalePlacement(ctx, sqlgen.UpdateHierarchyScalePlacementParams{
		OrgID: args.OrgID, AppID: args.AppID, PlacementID: args.PlacementID, Replicas: input.Replicas,
	})); err != nil {
		return err
	}
	digest := sha256.Sum256(spec)
	if tx.hierarchyReview != nil && tx.hierarchyReview.liveScale {
		return acceptLiveScale(ctx, tx, id, plan, spec, digest)
	}
	return hierarchyWrite(tx.queries.UpdateScaledApplication(ctx, sqlgen.UpdateScaledApplicationParams{
		OrgID: args.OrgID, AppID: args.AppID, Generation: signedStepGeneration(uint64(plan.BaseGeneration)), Spec: spec, SpecDigest: digest[:],
	}))
}

func scaledSpec(spec []byte, name string, replicas int32) ([]byte, error) {
	var resource map[string]json.RawMessage
	if err := json.Unmarshal(spec, &resource); err != nil {
		return nil, errcode.REQ006
	}
	var placements []map[string]json.RawMessage
	if err := json.Unmarshal(resource["placements"], &placements); err != nil {
		return nil, errcode.REQ006
	}
	for _, placement := range placements {
		var candidate string
		if json.Unmarshal(placement["name"], &candidate) == nil && candidate == name {
			placement["replicas"] = json.RawMessage(fmt.Sprint(replicas))
			data, err := json.Marshal(placements)
			if err != nil {
				return nil, err
			}
			resource["placements"] = data
			return json.Marshal(resource)
		}
	}
	return nil, errcode.REQ006
}

func hierarchyTx(transaction ports.TenantTx, ref model.ScopeRef) (*tenantTx, error) {
	tx, ok := transaction.(*tenantTx)
	if !ok || tx.store == nil || tx.store.role != API || tx.session.scope.Ref() != ref {
		return nil, ErrTenantScope
	}
	return tx, nil
}

func hierarchyDifference(action model.Action, input hierarchyInput, boundary hierarchyFingerprint,
	target work.ID, name string) ports.PlanDifferenceRecord {
	diff := ports.PlanDifferenceRecord{Reference: target, Change: "replace"}
	switch string(action) {
	case "planProjectCreate":
		diff.Component, diff.Change, diff.After = "projects", "add", input.Name
	case "planEnvironmentCreate":
		diff.Component, diff.Change, diff.After = "environments", "add", input.Name
	case "planEnvironmentAIPolicy":
		diff.Component = "aiPolicy"
		data, _ := json.Marshal(input.Policy)
		diff.After = string(data)
	case "planAppDelete":
		diff.Component, diff.Change, diff.Before = "applications", "remove", name
	case "planAppScale":
		diff.Component, diff.Reference = "placements", input.Placement
		diff.Before, diff.After = fmt.Sprint(boundary.Replicas), fmt.Sprint(input.Replicas)
	case "planOperationCancel":
		diff.Component, diff.Before = "cancellation", string(boundary.CancelPhase)
		diff.After = "Cancelling"
		if boundary.CancelPhase == "" {
			diff.Before, diff.After = string(model.OperationQueued), "Cancelled"
		}
	}
	return diff
}
