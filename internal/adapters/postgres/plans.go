package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"time"

	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/domain/plans/deploy"
	"github.com/codename-dev/codename/internal/domain/policy"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5/pgtype"
)

type PlanStore struct {
	identity *IdentityStore
	evaluate PlanEvaluator
}

// PlanEvaluator validates action input and resolves the resource using the same tenant transaction.
type PlanEvaluator func(context.Context, ports.TenantTx, model.Action, ports.ScopedResource, json.RawMessage) (PlanEvaluation, error)

type PlanEvaluation struct {
	SubjectName     string
	RequireFreshMFA bool
	Application     work.ID
	Resource        ports.ScopedResource
	Risk            model.Risk
	Irreversible    bool
	Changes         []plans.ChangeUnit
	DiffDigest      work.Digest
	SupplyDiff      *ports.PlanDifferenceRecord
}

func NewPlanStore(identity *IdentityStore, evaluate PlanEvaluator) *PlanStore {
	return &PlanStore{identity: identity, evaluate: evaluate}
}

var _ plans.Store = (*PlanStore)(nil)

type planRows struct {
	*tenantTx
	store *PlanStore
}

func (s *PlanStore) InTenant(transaction ports.TenantTx) (plans.Rows, error) {
	rows, err := s.identity.InTenant(transaction)
	if err != nil {
		return nil, err
	}
	return &planRows{tenantTx: rows.(*identityRows).tenant, store: s}, nil
}

func (tx *tenantTx) org() pgtype.UUID {
	return postgresID(tx.session.scope.Ref().OrganizationID)
}

func (tx *tenantTx) plan(ctx context.Context, id model.PlanID) (sqlgen.LockChangePlanRow, error) {
	if _, err := tx.queries.LockTokenScope(ctx, tokenScope(tx.session.scope.Ref())); err != nil {
		return sqlgen.LockChangePlanRow{}, lookupError(err)
	}
	row, err := tx.queries.LockChangePlan(ctx, sqlgen.LockChangePlanParams{OrgID: tx.org(), ID: postgresID(work.ID(id))})
	return row, lookupError(err)
}

func (tx *tenantTx) scopeFor(project, environment pgtype.UUID) model.ScopeRef {
	ref := tx.session.scope.Ref()
	ref.ProjectID, ref.EnvironmentID = project.Bytes, environment.Bytes
	return ref
}

func (tx *tenantTx) planValue(row sqlgen.LockChangePlanRow) model.ChangePlan {
	return model.ChangePlan{ID: model.PlanID(row.ID.Bytes), Scope: tx.scopeFor(row.ProjectID, row.EnvironmentID),
		Subject: model.SubjectID(row.ActorID.Bytes), Action: model.Action(row.Action), Phase: model.PlanPhase(row.Phase),
		Digest: digestValue(row.PPlanDigest), BaseGeneration: work.Generation(unsignedCounter(row.PBaseGeneration)), Risk: model.Risk(row.RiskLevel),
		Irreversible: row.Irreversible, ExpiresAt: row.ExpiresAt.Time.UTC()}
}

func (tx *tenantTx) GetForApply(ctx context.Context, id ports.PlanID) (ports.ChangePlan, error) {
	if tx.store == nil || tx.store.role != API {
		return ports.ChangePlan{}, ErrRowsUnavailable
	}
	row, err := tx.plan(ctx, id)
	value := tx.planValue(row)
	if !row.ID.Valid || !policy.Contains(tx.session.scope.Ref(), value.Scope) {
		return ports.ChangePlan{}, err
	}
	return value, err
}

func (tx *tenantTx) Insert(_ context.Context, plan ports.ChangePlan) error {
	if tx.store == nil || tx.store.role != API {
		return ErrRowsUnavailable
	}
	if tx.pendingPlan != (model.ChangePlan{}) || plan.ID == (model.PlanID{}) || plan.Scope != tx.session.scope.Ref() ||
		plan.Subject != tx.session.PrincipalID() {
		return ErrTenantScope
	}
	// SQL requires the immutable plan and its metadata in one INSERT.
	tx.pendingPlan = plan
	return nil
}

func (r *planRows) InsertMetadata(ctx context.Context, id model.PlanID, meta plans.Metadata) error {
	plan := r.pendingPlan
	actor, _, kind := planActor(meta.Credential)
	if plan.ID != id || id == (model.PlanID{}) || meta.Resource.Scope != plan.Scope ||
		kind != meta.SubjectKind || kind != r.session.scope.Subject().Kind() {
		return ErrTenantScope
	}
	if meta.ChangeCount < 0 || meta.ChangeCount > 500 ||
		(plan.Risk == model.RiskDestructive && meta.SubjectName == "") {
		return errcode.REQ006
	}
	inputDigest := sha256.Sum256(meta.Input)
	diff, kindName, impact, err := r.planPresentation(ctx, plan)
	if err != nil {
		return err
	}
	var buildSource []byte
	if plan.Action == deploy.Action {
		buildSource, err = encodeRunBuildSource(r.stagedReview.Intent.Source)
		if err != nil {
			return err
		}
	}
	planID := postgresID(work.ID(plan.ID))
	err = r.queries.InsertChangePlan(ctx, sqlgen.InsertChangePlanParams{
		OrgID: r.org(), ID: planID, ProjectID: postgresID(plan.Scope.ProjectID), EnvironmentID: postgresID(plan.Scope.EnvironmentID),
		ActorID: postgresID(work.ID(plan.Subject)), ActorKind: actor, Action: string(plan.Action), SubjectKind: kindName, SanitizedDiff: diff, Impact: impact,
		SubjectID: postgresID(meta.Resource.Resource.ID), InputDigest: inputDigest[:], DiffDigest: meta.DiffDigest[:],
		PlanDigest: plan.Digest[:], TypedInput: meta.Input, RunbuildSource: buildSource, BaseGeneration: signedStepGeneration(uint64(plan.BaseGeneration)),
		BasePolicyGeneration: signedStepGeneration(uint64(meta.PolicyGeneration)), TrustGeneration: signedStepGeneration(uint64(meta.TrustGeneration)),
		RiskLevel: sqlgen.Risk(plan.Risk), Irreversible: plan.Irreversible, ChangeCount: int32(meta.ChangeCount),
		Phase: sqlgen.PlanPhase(plan.Phase), ExpiresAt: timestamp(plan.ExpiresAt), ResourceFence: signedStepGeneration(uint64(meta.Resource.Resource.Fence)),
		SubjectName: pgtype.Text{String: meta.SubjectName, Valid: meta.SubjectName != ""},
	})
	if err != nil {
		return databaseError("could not insert plan and metadata", err)
	}
	if err := r.queries.BindObjectIndex(ctx, planID); err != nil {
		return lookupError(err)
	}
	if err := r.queries.IndexPlan(ctx, sqlgen.IndexPlanParams{ID: planID, OrgID: r.org()}); err != nil {
		return databaseError("could not index plan", err)
	}
	r.pendingPlan = model.ChangePlan{}
	return nil
}

func (r *planRows) planPresentation(ctx context.Context, plan model.ChangePlan) ([]byte, string, string, error) {
	if r.rollbackBase != 0 && r.rollbackBase != plan.BaseGeneration {
		return nil, "", "", errcode.PLAN003
	}
	switch {
	case plan.Action == deploy.RestartAction:
		impact := "rolling"
		if r.restartReview.Risk == model.RiskChange {
			impact = "disruptive"
		}
		diff, err := json.Marshal([]deploy.RestartReview{r.restartReview})
		return diff, "Application", impact, err
	case r.configurationReview != nil:
		data, kind, err := r.configurationReview.presentation(plan)
		return data, kind, "instant", err
	case r.backupJobInput != nil:
		data, impact, kind, err := r.backupJobPresentation(ctx, plan)
		return data, kind, impact, err
	case r.backupConfigBase != nil && r.backupConfigDiff != nil:
		if err := checkBackupWritable(ctx, r.queries, plan.Scope.InstallationID); err != nil {
			return nil, "", "", err
		}
		if *r.backupConfigBase != plan.BaseGeneration {
			return nil, "", "", errcode.PLAN003
		}
		data, err := json.Marshal([]ports.PlanDifferenceRecord{*r.backupConfigDiff})
		return data, "Organization", "instant", err
	case r.supplyDiff != nil:
		data, err := json.Marshal([]ports.PlanDifferenceRecord{*r.supplyDiff})
		return data, supplySubjectKind(plan.Action), "instant", err
	case r.fleetReview != nil:
		if err := r.fleetReview.checkReview(plan.Action); err != nil {
			return nil, "", "", err
		}
		data, err := json.Marshal(r.fleetReview.differences)
		return data, r.fleetReview.kind, r.fleetReview.impact, err
	case r.hierarchyReview != nil:
		if r.hierarchyReview.liveScale {
			if _, _, _, err := r.hierarchyReview.presentation(plan); err != nil {
				return nil, "", "", err
			}
			live := r.stagedReview
			live.Differences = []ports.PlanDifferenceRecord{r.hierarchyReview.difference}
			data, err := json.Marshal([]storedDeployment{live})
			return data, "Application", "rolling", err
		}
		return r.hierarchyReview.presentation(plan)
	case r.stagedTransitionAdoption != nil:
		return transitionPlanPresentation(r.stagedTransitionAdoption)
	case r.stagedHeld != nil:
		data, err := json.Marshal([]deploymentHold{*r.stagedHeld})
		return data, "Operation", "instant", err
	case len(r.stagedReview.Review.Steps) != 0:
		data, err := json.Marshal([]storedDeployment{r.stagedReview})
		impact := "rolling"
		if plan.Risk == model.RiskDestructive {
			impact = "data"
		}
		return data, "Application", impact, err
	default:
		return []byte("[]"), "resource", "instant", nil
	}
}

func planActor(credential policy.Credential) (string, policy.Credential, model.SubjectKind) {
	switch credential {
	case policy.Human:
		return "human", credential, model.SubjectHuman
	case policy.PAT:
		return "pat", credential, model.SubjectAutomation
	case policy.CI:
		return "ci", credential, model.SubjectAutomation
	case policy.AI:
		return "ai", credential, model.SubjectAutomation
	case policy.System:
		return "system", credential, model.SubjectSystem
	default:
		return "", 0, 0
	}
}

func credentialKind(kind string) policy.Credential {
	switch kind {
	case "human":
		return policy.Human
	case "pat":
		return policy.PAT
	case "ci":
		return policy.CI
	case "ai":
		return policy.AI
	case "system":
		return policy.System
	default:
		return 0
	}
}

func (r *planRows) Metadata(ctx context.Context, id model.PlanID) (plans.Metadata, error) {
	row, err := r.plan(ctx, id)
	ref := r.scopeFor(row.ProjectID, row.EnvironmentID)
	if err != nil || !row.ID.Valid || !policy.Contains(r.session.scope.Ref(), ref) {
		return plans.Metadata{}, err
	}
	_, credential, kind := planActor(credentialKind(row.ActorKind))
	return plans.Metadata{SubjectKind: kind, Credential: credential, Resource: ports.ScopedResource{
		Scope: ref, Resource: work.ResourceRef{ID: row.SubjectID.Bytes, Generation: work.Generation(unsignedCounter(row.PBaseGeneration)),
			Fence: work.ResourceFence(unsignedCounter(row.PResourceFence))},
	}, PolicyGeneration: work.Generation(unsignedCounter(row.PBasePolicyGeneration)), TrustGeneration: work.Generation(unsignedCounter(row.PTrustGeneration)),
		SubjectName: storedPlanSubject(row.RiskLevel, row.SubjectName), ChangeCount: int(row.ChangeCount), Input: row.TypedInput, DiffDigest: digestValue(row.PDiffDigest)}, nil
}

func storedPlanSubject(risk sqlgen.Risk, name string) string {
	if model.Risk(risk) == model.RiskDestructive {
		return name
	}
	return ""
}

func (r *planRows) SetPhase(ctx context.Context, id model.PlanID, phase model.PlanPhase) error {
	return requireWrite(r.queries.SetPlanPhase(ctx, sqlgen.SetPlanPhaseParams{
		OrgID: r.org(), ID: postgresID(work.ID(id)), Phase: sqlgen.PlanPhase(phase),
	}))
}

func (tx *tenantTx) Consume(ctx context.Context, evidence ports.ConsumeEvidence) error {
	if tx.store == nil || tx.store.role != API {
		return ErrRowsUnavailable
	}
	if evidence.PrincipalID != tx.session.PrincipalID() || evidence.PlanID == (model.PlanID{}) ||
		evidence.OperationID == (model.OperationID{}) {
		return ErrTenantScope
	}
	return requireWrite(tx.queries.ConsumeChangePlan(ctx, sqlgen.ConsumeChangePlanParams{
		OrgID: tx.org(), ID: postgresID(work.ID(evidence.PlanID)), PlanDigest: evidence.PlanDigest[:],
		ActorID: postgresID(work.ID(evidence.PrincipalID)), ID_2: postgresID(work.ID(evidence.OperationID)),
	}))
}

func (r *planRows) idempotencyArgs(ref plans.IdempotencyRef) (sqlgen.ReadPlanIdempotencyParams, error) {
	if ref.Scope != r.session.scope.Ref() || ref.Subject != r.session.PrincipalID() || ref.Action == "" {
		return sqlgen.ReadPlanIdempotencyParams{}, ErrTenantScope
	}
	scope, err := json.Marshal(ref.Scope)
	if err != nil {
		return sqlgen.ReadPlanIdempotencyParams{}, err
	}
	digest := sha256.Sum256(scope)
	return sqlgen.ReadPlanIdempotencyParams{OrgID: r.org(), ActorID: postgresID(work.ID(ref.Subject)),
		ScopeDigest: digest[:], Action: string(ref.Action), KeyMac: ref.Key[:]}, nil
}

func (r *planRows) LockIdempotency(ctx context.Context, ref plans.IdempotencyRef, now time.Time) (plans.IdempotencyRecord, error) {
	args, err := r.idempotencyArgs(ref)
	if err != nil {
		return plans.IdempotencyRecord{}, err
	}
	row, err := r.queries.ReadPlanIdempotency(ctx, args)
	if err != nil || !row.ExpiresAt.Time.After(now) {
		return plans.IdempotencyRecord{}, lookupError(err)
	}
	return plans.IdempotencyRecord{PlanID: model.PlanID(row.PlanID.Bytes), OperationID: model.OperationID(row.OperationID.Bytes),
		Digest: digestValue(row.KInputFingerprint), ExpiresAt: row.ExpiresAt.Time.UTC()}, nil
}

func (r *planRows) PutIdempotency(ctx context.Context, ref plans.IdempotencyRef, record plans.IdempotencyRecord) error {
	args, err := r.idempotencyArgs(ref)
	if err != nil {
		return err
	}
	plan, operation := postgresID(work.ID(record.PlanID)), postgresID(work.ID(record.OperationID))
	if operation.Valid {
		plan = pgtype.UUID{}
	}
	return databaseError("could not write idempotency result", r.queries.PutPlanIdempotency(ctx, sqlgen.PutPlanIdempotencyParams{
		OrgID: args.OrgID, ActorID: args.ActorID, ScopeDigest: args.ScopeDigest, Action: args.Action, KeyMac: args.KeyMac,
		InputFingerprint: record.Digest[:], PlanID: plan, OperationID: operation, ExpiresAt: timestamp(record.ExpiresAt),
	}))
}

func (r *planRows) Pending(ctx context.Context, subject model.SubjectID) ([]plans.Pending, error) {
	if subject != r.session.PrincipalID() {
		return nil, ErrTenantScope
	}
	slots, err := r.queries.ReadApprovalSlots(ctx, sqlgen.ReadApprovalSlotsParams{OrgID: r.org(), TokenID: postgresID(work.ID(subject))})
	if err != nil {
		return nil, lookupError(err)
	}
	pending := make([]plans.Pending, 0, len(slots))
	for _, slot := range slots {
		row, err := r.plan(ctx, model.PlanID(slot.PlanID.Bytes))
		if err != nil || !row.ID.Valid {
			return nil, errorsOrNotFound(err)
		}
		plan := r.planValue(row)
		pending = append(pending, plans.Pending{Plan: plan, Slot: int(slot.Slot),
			Resource: ports.ScopedResource{Scope: plan.Scope, Resource: work.ResourceRef{ID: row.SubjectID.Bytes}}})
	}
	return pending, nil
}

func errorsOrNotFound(err error) error {
	if err == nil {
		return ErrNotFound
	}
	return err
}

func (r *planRows) PutPending(ctx context.Context, token model.SubjectID, id model.PlanID, slot int) error {
	if token != r.session.PrincipalID() || slot < 1 || slot > 3 {
		return ErrTenantScope
	}
	return databaseError("could not reserve approval slot", r.queries.InsertApprovalSlot(ctx, sqlgen.InsertApprovalSlotParams{
		OrgID: r.org(), TokenID: postgresID(work.ID(token)), PlanID: postgresID(work.ID(id)), Slot: int16(slot),
	}))
}

func (r *planRows) DeletePending(ctx context.Context, id model.PlanID) error {
	return databaseError("could not release approval slot", r.queries.DeleteApprovalSlot(ctx, sqlgen.DeleteApprovalSlotParams{
		OrgID: r.org(), PlanID: postgresID(work.ID(id)),
	}))
}

func (r *planRows) ApprovalForPlan(ctx context.Context, id model.PlanID) (plans.Approval, error) {
	row, err := r.queries.FindPlanApproval(ctx, sqlgen.FindPlanApprovalParams{OrgID: r.org(), PlanID: postgresID(work.ID(id))})
	return plans.Approval{ID: row.ID.Bytes, PlanID: model.PlanID(row.PlanID.Bytes), Digest: digestValue(row.PlanDigest),
		ExpiresAt: row.ExpiresAt.Time, Decider: model.SubjectID(row.DecidedBy.Bytes),
		Receipt: ports.StepUpReceipt{ConsumedAt: row.MfaAt.Time, ChallengeID: model.ChallengeID(row.MfaChallengeID.Bytes)},
		Denied:  row.Phase == sqlgen.ApprovalPhaseDenied, Consumed: row.Phase == sqlgen.ApprovalPhaseConsumed}, lookupError(err)
}

func (r *planRows) InsertApproval(ctx context.Context, approval plans.Approval) error {
	return databaseError("could not insert approval", r.queries.InsertPlanApproval(ctx, sqlgen.InsertPlanApprovalParams{
		OrgID: r.org(), ID: postgresID(approval.ID), PlanID: postgresID(work.ID(approval.PlanID)),
		PlanDigest: approval.Digest[:], ExpiresAt: timestamp(approval.ExpiresAt),
	}))
}

func (r *planRows) DecideApproval(ctx context.Context, id model.PlanID, decider model.SubjectID, receipt ports.StepUpReceipt, deny bool) error {
	if decider != r.session.PrincipalID() {
		return ErrTenantScope
	}
	phase := sqlgen.ApprovalPhaseApproved
	if deny {
		phase = sqlgen.ApprovalPhaseDenied
	}
	return requireWrite(r.queries.DecidePlanApproval(ctx, sqlgen.DecidePlanApprovalParams{
		OrgID: r.org(), PlanID: postgresID(work.ID(id)), Phase: phase, DecidedAt: timestamp(receipt.ConsumedAt),
		DecidedBy: postgresID(work.ID(decider)), MfaChallengeID: postgresID(work.ID(receipt.ChallengeID)),
	}))
}

// ConsumeApproval succeeds only while the approval and its plan are live at database time; the caller
// already holds both rows, so a miss means one of them expired during the transaction.
func (r *planRows) ConsumeApproval(ctx context.Context, id work.ID, plan model.PlanID) error {
	err := requireWrite(r.queries.ConsumePlanApproval(ctx, sqlgen.ConsumePlanApprovalParams{
		OrgID: r.org(), PlanID: postgresID(work.ID(plan)), ID: postgresID(id),
	}))
	if errors.Is(err, ErrNotFound) {
		return errcode.APPROVAL001
	}
	return err
}

func (r *planRows) CheckActiveOperations(ctx context.Context, subject model.SubjectID) error {
	if subject != r.session.PrincipalID() {
		return ErrTenantScope
	}
	active, err := r.queries.CountActiveOperations(ctx, sqlgen.CountActiveOperationsParams{
		OrgID: r.org(), ActorID: postgresID(work.ID(subject)),
	})
	if err != nil {
		return lookupError(err)
	}
	if active >= 3 {
		return errcode.AI003
	}
	return nil
}

func (r *planRows) RecordAcceptance(ctx context.Context, id model.OperationID) error {
	return requireWrite(r.queries.RecordOperationAcceptance(ctx, sqlgen.RecordOperationAcceptanceParams{
		ID: r.org(), ID_2: postgresID(work.ID(id)),
	}))
}

var _ ports.Repository = (*PlanStore)(nil)

func (s *PlanStore) InTenantTx(ctx context.Context, scope ports.TenantScope, mode ports.TxMode, fn func(context.Context, ports.TenantTx) error) error {
	return s.identity.InTenantTx(ctx, scope, mode, fn)
}

func (*PlanStore) InInstallTx(context.Context, ports.InstallAction, ports.TxMode, func(context.Context, ports.InstallTx) error) error {
	return ErrRowsUnavailable
}

func (r *planRows) LockOrganizationForApply(ctx context.Context) error {
	_, err := r.queries.LockOrganizationForApply(ctx, r.org())
	r.applyingPlan = err == nil
	return lookupError(err)
}

func transitionPlanPresentation(review *transitionAdoptionPlan) ([]byte, string, string, error) {
	before := struct {
		Operation, Agent, Revision work.ID
		Generation, Fence          uint64
		RouteGeneration            uint64      `json:",omitempty"`
		RouteDigest                work.Digest `json:",omitzero"`
	}{
		Operation: review.Evidence.Operation, Agent: review.Evidence.PreviousAgent, Revision: review.Evidence.PreviousRevision,
		Generation: review.Evidence.Generation, Fence: review.Evidence.Fence,
		RouteGeneration: review.Evidence.PreviousRouteGeneration, RouteDigest: review.Evidence.PreviousRouteDigest,
	}
	old, err := json.Marshal(before)
	if err != nil {
		return nil, "", "", err
	}
	next, err := json.Marshal(review.Evidence)
	if err != nil {
		return nil, "", "", err
	}
	diff, err := json.Marshal([]ports.PlanDifferenceRecord{{Component: "transition-baseline",
		Reference: review.Evidence.Resource, Change: "replace", Before: string(old), After: string(next)}})
	return diff, "Operation", "instant", err
}
