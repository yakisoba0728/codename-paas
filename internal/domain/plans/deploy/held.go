package deploy

import (
	"context"
	"encoding/json"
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
}

type StepRows interface {
	// LockStep verifies the fence and locks the operation and the live effect.
	// Approved is the corresponding step from the review granted to this operation.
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
		op.Scope != tx.Session().Scope().Ref() || op.Action != Action {
		return false, errcode.RES001
	}
	switch op.Status.Phase {
	case model.OperationHeld:
		return false, nil
	case model.OperationQueued, model.OperationResolve, model.OperationBuild, model.OperationPublish,
		model.OperationPrepare, model.OperationVerify, model.OperationShift, model.OperationDrain, model.OperationRetryWait:
	case model.OperationCancelling, model.OperationSucceeded, model.OperationFailed, model.OperationCancelled, model.OperationPartiallyApplied:
		return false, errcode.PLAN003
	default:
		return false, errcode.PLAN003
	}
	current := rate(boundary.Current, publicRoutesChanged(boundary.Base, boundary.Desired))
	if current.Risk == "" || current.EffectDigest == (work.Digest{}) {
		return false, errcode.REQ006
	}
	if stepCovered(boundary.Approved, current) {
		return true, nil
	}
	return false, tx.Operations().SetPhase(ctx, op.ID, fence, model.PhaseChange{
		Phase: model.OperationHeld, Reason: model.ReasonPolicyChanged,
	})
}

func stepCovered(approved, current RatedStep) bool {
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
}

// HeldRows binds a resolution to observed effects and the current reviewed
// replacement. AcceptResolution rechecks the resolution's safety and stages it
// atomically with the human plan, without performing any external effect.
type HeldRows interface {
	ResolveHeld(context.Context, ports.TenantTx, ports.ScopedResource, ResolveRequest) (HeldSnapshot, error)
	AcceptResolution(context.Context, ports.TenantTx, model.ChangePlan, HeldSnapshot, ResolveRequest) error
}

func (r *rows) heldBoundary(ctx context.Context, base plans.Boundary, input json.RawMessage) (plans.Boundary, error) {
	request, snapshot, err := r.store.resolveHeld(ctx, r.tx, base.Resource, input)
	if err != nil {
		return plans.Boundary{}, err
	}
	base.DiffDigest, err = digest("deploy-held-resolution", snapshot)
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
	if op.Scope != resource.Scope || work.ID(op.ID) != resource.Resource.ID ||
		op.Action != Action || op.ID == (model.OperationID{}) {
		return ResolveRequest{}, HeldSnapshot{}, errcode.RES001
	}
	if op.Generation != resource.Resource.Generation {
		return ResolveRequest{}, HeldSnapshot{}, errcode.PLAN003
	}
	return request, snapshot, nil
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
	fingerprint, err := digest("deploy-held-resolution", snapshot)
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
