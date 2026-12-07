package deploy

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/domain/policy"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

type StepBoundary struct {
	Operation model.Operation
	Approved  RatedStep
	Current   Step
	Base      Vector
	Desired   Vector

	AcceptedPolicyGeneration work.Generation
	CurrentPolicyGeneration  work.Generation
	CPHistoryRegressed       bool
	ResultUnknown            bool
	AIDisabled               bool
	PrincipalRevoked         bool
}

type StepRows interface {
	// LockStep verifies the fence and locks the operation and the live effect.
	// Approved is the corresponding step from the review granted to this operation.
	// Return the accepted and live policy generations and all applicable hold conditions.
	LockStep(context.Context, ports.TenantTx, ports.LeaseFence) (StepBoundary, error)
}

// CheckStep runs before each new effect. A false result with no error is a
// durable hold once the caller commits the transaction.
func CheckStep(ctx context.Context, tx ports.TenantTx, rows StepRows, fence ports.LeaseFence) (bool, error) {
	if rows == nil || fence.Token == 0 || fence.Key.Step == 0 ||
		tx.Session().Scope().Ref().OrganizationID != fence.Key.OrganizationID {
		return false, errcode.REQ006
	}
	boundary, err := rows.LockStep(ctx, tx, fence)
	if err != nil {
		return false, err
	}
	op := boundary.Operation
	if op.ID != fence.Key.OperationID || op.ID == (model.OperationID{}) ||
		op.Scope != tx.Session().Scope().Ref() || (op.Action != Action && op.Action != RestartAction && op.Action != ScaleAction) {
		return false, errcode.RES001
	}
	if proceed, err := stepPhaseAllows(op.Status.Phase); !proceed {
		return false, err
	}
	current := Reassess(boundary.Current, boundary.Base, boundary.Desired)
	if current.Risk == "" || current.EffectDigest == (work.Digest{}) {
		return false, errcode.REQ006
	}
	if boundary.AcceptedPolicyGeneration == 0 || boundary.CurrentPolicyGeneration == 0 {
		return false, errcode.REQ006
	}
	reason := stepHoldReason(boundary, current)
	if reason == "" {
		return true, nil
	}
	change := model.PhaseChange{Phase: model.OperationHeld, Reason: reason}
	if reason == model.ReasonRiskEscalated {
		change.Detail = EscalationDetail(boundary.Approved, current)
	}
	return false, tx.Operations().SetPhase(ctx, op.ID, fence, change)
}

// stepPhaseAllows reports whether an operation in phase may run its next
// effect. A held operation stays held without error; a cancelling or terminal
// operation is refused.
func stepPhaseAllows(phase model.OperationPhase) (bool, error) {
	switch phase {
	case model.OperationHeld:
		return false, nil
	case model.OperationQueued, model.OperationResolve, model.OperationBuild, model.OperationPublish,
		model.OperationPrepare, model.OperationVerify, model.OperationShift, model.OperationDrain, model.OperationRetryWait:
		return true, nil
	case model.OperationCancelling, model.OperationSucceeded, model.OperationFailed, model.OperationCancelled, model.OperationPartiallyApplied:
		return false, errcode.PLAN003
	default:
		return false, errcode.PLAN003
	}
}

func Reassess(step Step, base, desired Vector) RatedStep {
	return rate(step, publicRoutesChanged(base, desired))
}

func stepHoldReason(boundary StepBoundary, current RatedStep) model.OperationReason {
	// D-055 records the applicable reason with the most restrictive resolution.
	candidates := [...]struct {
		reason  model.OperationReason
		applies bool
	}{
		{model.ReasonCPHistoryRegressed, boundary.CPHistoryRegressed},
		{model.ReasonResultUnknown, boundary.ResultUnknown},
		{model.ReasonAIDisabled, boundary.AIDisabled},
		{model.ReasonPrincipalRevoked, boundary.PrincipalRevoked},
		{model.ReasonPolicyChanged, boundary.AcceptedPolicyGeneration != boundary.CurrentPolicyGeneration},
		{model.ReasonRiskEscalated, !CoversStep(boundary.Approved, current)},
	}
	for _, candidate := range candidates {
		if candidate.applies {
			return candidate.reason
		}
	}
	return ""
}

// EscalationDetail describes which parts of the live effect raised the risk.
func EscalationDetail(approved, current RatedStep) string {
	changes := []string{fmt.Sprintf("승인 등급 %s → 현재 등급 %s", approved.Risk, current.Risk)}
	if current.ChangesPublicExposure && !approved.ChangesPublicExposure {
		changes = append(changes, "공개 노출")
	}
	if current.Irreversible && !approved.Irreversible {
		changes = append(changes, "비가역")
	}
	if current.MayLoseData && !approved.MayLoseData {
		changes = append(changes, "데이터 손실 가능")
	}
	if current.Stage != approved.Stage || current.EffectDigest != approved.EffectDigest {
		changes = append(changes, "효과 변경")
	}
	return strings.Join(changes, ", ")
}

// CoversStep reports whether an approved effect covers the current assessed risk.
func CoversStep(approved, current RatedStep) bool {
	return approved.Stage == current.Stage && approved.EffectDigest == current.EffectDigest &&
		policy.RiskRank(current.Risk) <= policy.RiskRank(approved.Risk) &&
		(!current.ChangesPublicExposure || approved.ChangesPublicExposure) &&
		(!current.Irreversible || approved.Irreversible) &&
		(!current.MayLoseData || approved.MayLoseData)
}

type Resolution string

const (
	Retry    Resolution = "retry"
	Skip     Resolution = "skip"
	Rollback Resolution = "rollback"
)

type ResolveRequest struct {
	BaseGeneration work.Generation `json:"baseGeneration"`
	Resolution     Resolution      `json:"resolution"`
	Reason         string          `json:"reason"`
}

type HeldSnapshot struct {
	Operation      model.Operation
	EffectEvidence work.Digest
	CurrentReview  work.Digest
	Approved       RatedStep `json:",omitzero"`
	Current        RatedStep `json:",omitzero"`
}

// HeldRows binds a resolution to observed effects and the current reviewed
// replacement. AcceptResolution rechecks the resolution's safety and stages it
// atomically with the human plan, without performing any external effect.
// Retry replaces the approved step and digest with the snapshot's current evaluation.
type HeldRows interface {
	ResolveHeld(context.Context, ports.TenantTx, ports.ScopedResource, ResolveRequest) (HeldSnapshot, error)
	AcceptResolution(context.Context, ports.TenantTx, model.ChangePlan, HeldSnapshot, ResolveRequest) error
}

func (r *rows) heldBoundary(ctx context.Context, base plans.Boundary, input json.RawMessage) (plans.Boundary, error) {
	request, snapshot, err := r.store.resolveHeld(ctx, r.tx, base.Resource, input)
	if err != nil {
		return plans.Boundary{}, err
	}
	if request.Resolution == Retry {
		if snapshot.Operation.Status.Reason == model.ReasonRiskEscalated &&
			(snapshot.Current.Risk == "" || snapshot.Current.Risk != classify(snapshot.Current.Step) ||
				snapshot.Current.EffectDigest == (work.Digest{})) {
			return plans.Boundary{}, errcode.REQ006
		}
		if policy.RiskRank(snapshot.Current.Risk) > policy.RiskRank(base.Policy.Risk) {
			base.Policy.Risk = snapshot.Current.Risk
		}
		base.Irreversible = snapshot.Current.Irreversible
	}
	base.RequireApproval = request.Resolution == Skip || request.Resolution == Rollback
	base.DiffDigest, err = HeldReviewDigest(snapshot)
	base.Changes = []plans.ChangeUnit{{Target: base.Resource.Resource.ID, Transition: ResolveHeldAction}}
	r.held, r.expectedGeneration = &snapshot, request.BaseGeneration
	return base, err
}

func (s Store) resolveHeld(ctx context.Context, tx ports.TenantTx, resource ports.ScopedResource, input json.RawMessage) (ResolveRequest, HeldSnapshot, error) {
	var request ResolveRequest
	if err := decode(input, &request); err != nil || !request.valid() {
		return ResolveRequest{}, HeldSnapshot{}, errcode.REQ006
	}
	if s.Held == nil {
		return ResolveRequest{}, HeldSnapshot{}, errcode.PLATFORM001
	}
	snapshot, err := s.Held.ResolveHeld(ctx, tx, resource, request)
	if err != nil {
		return ResolveRequest{}, HeldSnapshot{}, err
	}
	op := snapshot.Operation
	if op.Scope != resource.Scope || work.ID(op.ID) != resource.Resource.ID || op.ID == (model.OperationID{}) {
		return ResolveRequest{}, HeldSnapshot{}, errcode.RES001
	}
	if op.Generation != resource.Resource.Generation {
		return ResolveRequest{}, HeldSnapshot{}, errcode.PLAN003
	}
	return request, snapshot, nil
}

// HeldReviewDigest binds the resolution to the operation and its observed effects.
func HeldReviewDigest(snapshot HeldSnapshot) (work.Digest, error) {
	return digest("deploy-held-resolution", snapshot)
}

func (s Store) applyResolution(ctx context.Context, tx ports.TenantTx, plan model.ChangePlan) error {
	rows, err := s.Plans.InTenant(tx)
	if err != nil {
		return err
	}
	metadata, err := rows.Metadata(ctx, plan.ID)
	if err != nil {
		return err
	}
	request, snapshot, err := s.resolveHeld(ctx, tx, metadata.Resource, metadata.Input)
	if err != nil {
		return err
	}
	fingerprint, err := HeldReviewDigest(snapshot)
	if err != nil {
		return err
	}
	if fingerprint != metadata.DiffDigest || !snapshot.resolvable() || snapshot.Operation.Generation != request.BaseGeneration {
		return errcode.PLAN003
	}
	return s.Held.AcceptResolution(ctx, tx, plan, snapshot, request)
}

func (snapshot HeldSnapshot) resolvable() bool {
	return snapshot.Operation.Status.Phase == model.OperationHeld &&
		snapshot.Operation.Status.Reason != model.ReasonCPHistoryRegressed &&
		snapshot.Operation.Status.Validate() == nil &&
		snapshot.EffectEvidence != (work.Digest{}) && snapshot.CurrentReview != (work.Digest{})
}

func (r ResolveRequest) valid() bool {
	return (r.Resolution == Retry || r.Resolution == Skip || r.Resolution == Rollback) &&
		strings.TrimSpace(r.Reason) != "" && utf8.RuneCountInString(r.Reason) <= 512
}
