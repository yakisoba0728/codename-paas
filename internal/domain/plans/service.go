// Package plans accepts and applies reviewed, generation-bound changes.
package plans

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/codename-dev/codename/internal/domain/policy"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

const planTTL = 15 * time.Minute
const idempotencyTTL = 24 * time.Hour

type Confirmation func(context.Context, ports.TenantTx, model.ChangePlan, work.Generation, int, secretvalue.Value) error

type Repository interface {
	InTenantTx(context.Context, ports.TenantScope, ports.TxMode, func(context.Context, ports.TenantTx) error) error
}

type Service struct {
	repo     Repository
	store    Store
	registry ports.PlanRegistry
	audit    ports.Audit
	clock    interface{ Now() time.Time }
	ids      ports.IDSource
	stepUp   ports.StepUpAuthenticator
	confirm  Confirmation
	key      work.Digest
}

func New(repo Repository, store Store, registry ports.PlanRegistry, audit ports.Audit, clock interface{ Now() time.Time }, ids ports.IDSource, stepUp ports.StepUpAuthenticator, confirm Confirmation, key secretvalue.Value) (*Service, error) {
	if repo == nil || store == nil || registry == nil || audit == nil || clock == nil || ids == nil || stepUp == nil || confirm == nil {
		return nil, errcode.REQ006
	}
	service := &Service{repo: repo, store: store, registry: registry, audit: audit, clock: clock, ids: ids, stepUp: stepUp, confirm: confirm}
	err := key.Reveal(func(value []byte) error {
		if len(value) != len(service.key) {
			return errcode.REQ006
		}
		copy(service.key[:], value)
		if service.key == (work.Digest{}) {
			return errcode.REQ006
		}
		return nil
	})
	if err != nil {
		return nil, errcode.REQ006
	}
	return service, nil
}

type CreateRequest struct {
	Scope              model.TenantScope
	RequestID          model.RequestID
	Action             model.Action
	Target             work.ID
	Input              any
	IdempotencyKey     string
	ExpectedGeneration *work.Generation
	PrepareInput       func(context.Context, ports.TenantTx) (any, error)
	BindInput          func(work.ID) any
	Stage              func(context.Context, ports.TenantTx, model.ChangePlan) error
}

func (s *Service) Create(ctx context.Context, request CreateRequest) (model.ChangePlan, error) {
	rule, known := policy.Lookup(request.Action)
	if !known || rule.Risk == model.RiskRead || !strings.HasPrefix(string(request.Action), "plan") {
		return model.ChangePlan{}, errcode.AUTH002
	}
	if err := s.awaitTransitionReview(ctx, request); err != nil {
		return model.ChangePlan{}, err
	}
	var plan model.ChangePlan
	err := s.transact(ctx, request.Scope, request.RequestID, request.Action, func(ctx context.Context, tx ports.TenantTx, rows Rows) error {
		input, err := CanonicalInput(request.Input)
		if err != nil {
			return err
		}
		key, err := keyDigest(s.key, request.IdempotencyKey)
		if err != nil {
			return err
		}
		plan, err = s.create(ctx, tx, rows, request, input, key)
		if err != nil {
			return err
		}
		if request.Stage != nil {
			if err := request.Stage(ctx, tx, plan); err != nil {
				return err
			}
		}
		return s.accepted(ctx, tx, request.Action, model.OperationID{})
	})
	if err != nil {
		return model.ChangePlan{}, err
	}
	return plan, nil
}

// TransitionPlanPreparation waits outside the tenant transaction until the
// signer can review an adoption plan's stored observation.
type TransitionPlanPreparation interface {
	AwaitTransitionReview(context.Context, model.ScopeRef, work.ID, json.RawMessage) error
}

func (s *Service) awaitTransitionReview(ctx context.Context, request CreateRequest) error {
	prepare, ok := s.registry.(TransitionPlanPreparation)
	if !ok || request.Action != model.PlanTransitionAdoption || request.PrepareInput != nil {
		return nil
	}
	input, err := CanonicalInput(request.Input)
	if err != nil {
		return nil
	}
	return prepare.AwaitTransitionReview(ctx, request.Scope.Ref(), request.Target, input)
}

func (s *Service) create(ctx context.Context, tx ports.TenantTx, rows Rows, request CreateRequest, input json.RawMessage, key work.Digest) (model.ChangePlan, error) {
	principal := request.Scope.Subject()
	now := s.clock.Now()
	ref := IdempotencyRef{Subject: principal.ID(), Scope: request.Scope.Ref(), Action: request.Action, Key: key}
	hash, err := jsonDigest("plan-request", struct {
		Target work.ID
		Input  json.RawMessage
	}{request.Target, input})
	if err != nil {
		return model.ChangePlan{}, err
	}
	record, err := rows.LockIdempotency(ctx, ref, now)
	if err != nil {
		return model.ChangePlan{}, err
	}
	resource := ports.ScopedResource{Scope: request.Scope.Ref(), Resource: work.ResourceRef{ID: request.Target}}
	if record.ExpiresAt.After(now) {
		return s.replayCreate(ctx, tx, rows, request, input, record, ref, hash, resource)
	}
	if request.PrepareInput != nil {
		prepared, err := request.PrepareInput(ctx, tx)
		if err != nil {
			return model.ChangePlan{}, err
		}
		input, err = CanonicalInput(prepared)
		if err != nil {
			return model.ChangePlan{}, err
		}
	}
	boundary, requirement, handlerOK, err := s.authorize(ctx, rows, principal, request.Action, resource, input)
	if err != nil {
		return model.ChangePlan{}, err
	}
	if !handlerOK {
		return model.ChangePlan{}, errcode.AUTH002
	}
	if request.ExpectedGeneration != nil && *request.ExpectedGeneration != boundary.Resource.Resource.Generation {
		return model.ChangePlan{}, errcode.PLAN003
	}
	planID, err := s.newID()
	if err != nil {
		return model.ChangePlan{}, err
	}
	if request.BindInput != nil {
		input, err = CanonicalInput(request.BindInput(planID))
		if err != nil {
			return model.ChangePlan{}, err
		}
	}
	plan, metadata, err := s.prepare(boundary, principal, request.Action, input, now, planID)
	if err != nil {
		return model.ChangePlan{}, err
	}
	if err := s.persist(ctx, tx, rows, &plan, metadata, requirement); err != nil {
		return model.ChangePlan{}, err
	}
	return plan, rows.PutIdempotency(ctx, ref, IdempotencyRecord{Digest: hash, PlanID: plan.ID, ExpiresAt: now.Add(idempotencyTTL)})
}

func (s *Service) replayCreate(ctx context.Context, tx ports.TenantTx, rows Rows, request CreateRequest, input json.RawMessage,
	record IdempotencyRecord, ref IdempotencyRef, hash work.Digest, resource ports.ScopedResource,
) (model.ChangePlan, error) {
	if EdgeConfiguration(request.Action) {
		if hash != record.Digest {
			return model.ChangePlan{}, errcode.PLAN004
		}
		return s.replayReviewedPlan(ctx, tx, rows, request, record.PlanID)
	}
	if ports.IsSupplyPlan(request.Action) {
		input = nil
	}
	_, _, handlerOK, err := s.authorize(ctx, rows, request.Scope.Subject(), request.Action, resource, input)
	if err != nil {
		return model.ChangePlan{}, err
	}
	if !handlerOK {
		return model.ChangePlan{}, errcode.AUTH002
	}
	if hash != record.Digest {
		return model.ChangePlan{}, errcode.PLAN004
	}
	plan, err := tx.Plans().GetForApply(ctx, record.PlanID)
	if err == nil && (plan.Scope != ref.Scope || plan.Subject != request.Scope.Subject().ID() || plan.Action != request.Action) {
		return model.ChangePlan{}, errcode.RES001
	}
	return plan, err
}

func (s *Service) replayReviewedPlan(ctx context.Context, tx ports.TenantTx, rows Rows, request CreateRequest, id model.PlanID) (model.ChangePlan, error) {
	principal := request.Scope.Subject()
	plan, metadata, err := readPlan(ctx, tx, rows, id, request.Scope.Ref())
	if err != nil {
		return model.ChangePlan{}, err
	}
	if plan.Subject != principal.ID() || plan.Action != request.Action || metadata.SubjectKind != principal.Kind() {
		return model.ChangePlan{}, errcode.RES001
	}
	_, err = s.authorizeReviewedEdge(ctx, rows, principal, plan, metadata)
	return plan, err
}

func (s *Service) authorize(ctx context.Context, rows Rows, principal ports.Principal, action model.Action, resource ports.ScopedResource, input json.RawMessage) (Boundary, policy.Requirement, bool, error) {
	_, handlerOK := s.registry.Lookup(action)
	boundary, err := rows.Boundary(ctx, principal, action, resource, input)
	if err != nil {
		return Boundary{}, policy.None, handlerOK, err
	}
	if boundary.Resource.Scope != resource.Scope || boundary.Resource.Resource.ID != resource.Resource.ID ||
		boundary.TrustGeneration == 0 {
		return Boundary{}, policy.None, handlerOK, errcode.RES001
	}
	requirement, err := policy.Evaluate(boundary.Access, principal, action, boundary.Resource, boundary.Policy, boundary.Irreversible)
	if err == nil && principal.Kind() != model.SubjectHuman && TailnetBinding(action, input) != (work.ID{}) {
		if boundary.Access.Credential == policy.AI {
			return Boundary{}, policy.None, handlerOK, errcode.AI002
		}
		return Boundary{}, policy.None, handlerOK, errcode.AUTH002
	}
	evidence, hasEvidencePolicy := rows.(EvidencePolicy)
	if err == nil && (boundary.RequireFreshMFA || hasEvidencePolicy && evidence.RequireApplyMFA(action)) {
		if boundary.Access.Credential != policy.Human {
			return Boundary{}, policy.None, handlerOK, errcode.AUTH002
		}
		requirement = policy.FreshMFA
		if boundary.RequireApproval {
			requirement = policy.ApprovalWithFreshMFA
		}
	}
	return boundary, requirement, handlerOK, err
}

func (s *Service) prepare(boundary Boundary, principal ports.Principal, action model.Action, input json.RawMessage, now time.Time, id work.ID) (model.ChangePlan, Metadata, error) {
	count, err := countChanges(boundary.Changes)
	if err != nil {
		return model.ChangePlan{}, Metadata{}, err
	}
	plan := model.ChangePlan{
		ID: model.PlanID(id), Scope: boundary.Resource.Scope, Subject: principal.ID(), Action: action,
		Phase: model.PlanReady, BaseGeneration: boundary.Resource.Resource.Generation,
		Risk: boundary.Policy.Risk, Irreversible: boundary.Irreversible, ExpiresAt: now.Add(planTTL).UTC().Truncate(time.Microsecond),
	}
	metadata := Metadata{
		SubjectKind: principal.Kind(), Credential: boundary.Access.Credential, Resource: boundary.Resource,
		PolicyGeneration: boundary.Policy.Generation, TrustGeneration: boundary.TrustGeneration,
		ChangeCount: count, Input: input, DiffDigest: boundary.DiffDigest,
	}
	if plan.Risk == model.RiskDestructive {
		metadata.SubjectName = boundary.SubjectName
	}
	plan.Digest, err = reviewDigest(plan, metadata)
	return plan, metadata, err
}

func countChanges(changes []ChangeUnit) (int, error) {
	if len(changes) > 500 {
		return 0, errcode.REQ006
	}
	seen := make(map[ChangeUnit]struct{}, len(changes))
	for _, change := range changes {
		if change.Target == (work.ID{}) || change.Transition == "" {
			return 0, errcode.REQ006
		}
		seen[change] = struct{}{}
	}
	return len(seen), nil
}

func reviewDigest(plan model.ChangePlan, metadata Metadata) (work.Digest, error) {
	normalized, err := canonicalObject(metadata.Input)
	if err != nil {
		return work.Digest{}, err
	}
	metadata.Input = normalized
	plan.Digest = work.Digest{}
	plan.Phase = ""
	return jsonDigest("change-plan", struct {
		Plan     model.ChangePlan
		Metadata Metadata
	}{plan, metadata})
}

func (s *Service) persist(ctx context.Context, tx ports.TenantTx, rows Rows, plan *model.ChangePlan, metadata Metadata, requirement policy.Requirement) error {
	needsApproval := requirement == policy.Approval || requirement == policy.ApprovalOrConfirmation || requirement == policy.ApprovalWithFreshMFA
	if needsApproval {
		plan.Phase = model.PlanAwaitingApproval
	}
	if err := tx.Plans().Insert(ctx, *plan); err != nil {
		return err
	}
	if err := rows.InsertMetadata(ctx, plan.ID, metadata); err != nil {
		return err
	}
	if needsApproval {
		return s.requestApproval(ctx, rows, *plan, metadata)
	}
	return nil
}

func (s *Service) requestApproval(ctx context.Context, rows Rows, plan model.ChangePlan, metadata Metadata) error {
	id, err := s.newID()
	if err != nil {
		return err
	}
	if metadata.Credential == policy.AI {
		pending, err := rows.Pending(ctx, plan.Subject)
		if err != nil {
			return err
		}
		slot, err := allocateSlot(ctx, rows, plan, metadata, pending, s.clock.Now())
		if err != nil {
			return err
		}
		if err := rows.PutPending(ctx, plan.Subject, plan.ID, slot); err != nil {
			return err
		}
	}
	return rows.InsertApproval(ctx, Approval{ID: id, PlanID: plan.ID, Digest: plan.Digest, ExpiresAt: plan.ExpiresAt})
}

func allocateSlot(ctx context.Context, rows Rows, plan model.ChangePlan, metadata Metadata, pending []Pending, now time.Time) (int, error) {
	var occupied [3]bool
	for _, entry := range pending {
		if entry.Slot < 1 || entry.Slot > len(occupied) || entry.Plan.Subject != plan.Subject ||
			entry.Plan.Scope.OrganizationID != plan.Scope.OrganizationID {
			return 0, errcode.PLATFORM001
		}
		free, err := releaseSlot(ctx, rows, entry, plan, metadata, now)
		if err != nil {
			return 0, err
		}
		occupied[entry.Slot-1] = !free
	}
	for index, used := range occupied {
		if !used {
			return index + 1, nil
		}
	}
	return 0, errcode.AI003
}

func releaseSlot(ctx context.Context, rows Rows, entry Pending, plan model.ChangePlan, metadata Metadata, now time.Time) (bool, error) {
	if entry.Plan.Phase != model.PlanAwaitingApproval {
		return true, rows.DeletePending(ctx, entry.Plan.ID)
	}
	phase := model.PlanExpired
	if entry.Plan.ExpiresAt.After(now) {
		if entry.Plan.Action != plan.Action || entry.Plan.Scope != plan.Scope || entry.Resource.Resource.ID != metadata.Resource.Resource.ID {
			return false, nil
		}
		phase = model.PlanSuperseded
	}
	if err := rows.SetPhase(ctx, entry.Plan.ID, phase); err != nil {
		return false, err
	}
	return true, rows.DeletePending(ctx, entry.Plan.ID)
}

func (s *Service) newID() (work.ID, error) { return id.Next(s.ids) }

func (s *Service) transact(ctx context.Context, scope model.TenantScope, request model.RequestID, action model.Action, run func(context.Context, ports.TenantTx, Rows) error) error {
	if !scope.Valid() || request == (model.RequestID{}) {
		return errcode.REQ006
	}
	ctx = ports.WithRequestID(ctx, request)
	err := s.repo.InTenantTx(ctx, scope, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
		if tx.Session().Scope() != scope || tx.Session().PrincipalID() != scope.Subject().ID() || tx.Session().TraceID() != request {
			return errcode.AUTH002
		}
		rows, err := s.store.InTenant(tx)
		if err != nil {
			return err
		}
		return run(ctx, tx, rows)
	})
	code := errcode.Of(err)
	if err == nil || code == errcode.PLATFORM001 || code == errcode.PLATFORM002 {
		return err
	}
	return s.denied(ctx, scope, request, action, err)
}

func (s *Service) denied(ctx context.Context, scope model.TenantScope, request model.RequestID, action model.Action, denial error) error {
	record := ports.DeniedAudit{
		AuditRecord: ports.AuditRecord{SubjectID: scope.Subject().ID(), RequestID: request, Action: action, Code: string(errcode.Of(denial))},
		Scope:       scope,
	}
	if err := s.audit.AppendDenied(ctx, record); err != nil {
		return errcode.New(errcode.PLATFORM001, err)
	}
	return denial
}

func (s *Service) accepted(ctx context.Context, tx ports.TenantTx, action model.Action, operation model.OperationID) error {
	return s.audit.AppendInTx(ctx, tx, ports.AuditRecord{
		SubjectID: tx.Session().PrincipalID(), RequestID: tx.Session().TraceID(), Action: action, OperationID: operation,
	})
}

func (s *Service) authorizeReviewedEdge(ctx context.Context, rows Rows, principal ports.Principal,
	plan model.ChangePlan, meta Metadata) (Boundary, error) {
	boundary, err := rows.Boundary(ctx, principal, plan.Action, meta.Resource, nil)
	if err != nil {
		return boundary, err
	}
	handler, ok := s.registry.Lookup(plan.Action)
	if !ok || handler == nil || boundary.Access.Credential != meta.Credential ||
		boundary.Resource != meta.Resource || boundary.TrustGeneration == 0 {
		return boundary, errcode.AUTH002
	}
	boundary.Policy.Risk = plan.Risk
	_, err = policy.Evaluate(boundary.Access, principal, plan.Action, meta.Resource, boundary.Policy, plan.Irreversible)
	return boundary, err
}
