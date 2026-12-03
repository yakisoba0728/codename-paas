package plans_test

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/domain/plans/deploy"
	"github.com/codename-dev/codename/internal/domain/policy"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/testkit"
)

var scopeRef = model.ScopeRef{
	InstallationID: work.ID{1}, OrganizationID: work.ID{2},
	ProjectID: work.ID{3}, EnvironmentID: work.ID{4},
}

var fixtureRequest = model.RequestID{5}
var target = work.ID{6}
var otherTarget = work.ID{8}

type fixture struct {
	service            *plans.Service
	clock              *testkit.Clock
	repo               *repository
	ai, otherAI, human model.TenantScope
}

type repository struct {
	mu    sync.Mutex
	state state
}

type state struct {
	plans              map[model.PlanID]model.ChangePlan
	meta               map[model.PlanID]plans.Metadata
	idempotency        map[plans.IdempotencyRef]plans.IdempotencyRecord
	reviews            map[model.PlanID]deploy.Review
	approvals          map[model.PlanID]plans.Approval
	pending            map[model.PlanID]int
	operations         map[model.OperationID]model.Operation
	outbox             []ports.DispatchNotice
	proofs             map[ports.ActionIntent]bool
	confirmed          bool
	confirmationExpiry time.Time
	approvedStep       deploy.RatedStep
	liveStep           deploy.Step
	snapshot           deploy.Snapshot
	otherGeneration    work.Generation
	policyGeneration   work.Generation
	heldEvidence       work.Digest
	revoked            model.SubjectID
	denyAccept         bool
}

func (s state) clone() state {
	s.plans = maps.Clone(s.plans)
	s.meta = maps.Clone(s.meta)
	s.idempotency = maps.Clone(s.idempotency)
	s.reviews = maps.Clone(s.reviews)
	s.approvals = maps.Clone(s.approvals)
	s.pending = maps.Clone(s.pending)
	s.operations = maps.Clone(s.operations)
	s.outbox = slices.Clone(s.outbox)
	s.proofs = maps.Clone(s.proofs)
	return s
}

func (r *repository) tenant(ctx context.Context, scope model.TenantScope, _ ports.TxMode, run func(context.Context, ports.TenantTx) error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	copy := r.state.clone()
	if err := run(ctx, transaction{state: &copy, scope: scope, trace: ports.RequestIDFromContext(ctx)}); err != nil {
		return err
	}
	r.state = copy
	return nil
}

func (*repository) AppendInTx(context.Context, ports.TenantTx, ports.AuditRecord) error { return nil }
func (*repository) AppendDenied(context.Context, ports.DeniedAudit) error               { return nil }

type transaction struct {
	ports.TenantTx
	*state
	scope model.TenantScope
	trace model.RequestID
}

func (t transaction) Session() ports.RLSSession       { return t }
func (t transaction) Scope() model.TenantScope        { return t.scope }
func (t transaction) PrincipalID() model.SubjectID    { return t.scope.Subject().ID() }
func (t transaction) TraceID() model.RequestID        { return t.trace }
func (t transaction) Plans() ports.PlanRows           { return t }
func (t transaction) Outbox() ports.OutboxRows        { return t }
func (t transaction) Operations() ports.OperationRows { return t }

func (t transaction) GetForApply(_ context.Context, id model.PlanID) (model.ChangePlan, error) {
	return t.plans[id], nil
}

func (t transaction) Insert(_ context.Context, plan model.ChangePlan) error {
	t.plans[plan.ID] = plan
	return nil
}

func (t transaction) Consume(_ context.Context, evidence model.ConsumeEvidence) error {
	plan := t.plans[evidence.PlanID]
	if plan.Phase == model.PlanApplied {
		return errcode.PLAN005
	}
	plan.Phase = model.PlanApplied
	t.plans[plan.ID] = plan
	return nil
}

func (t transaction) InsertAuthorized(_ context.Context, accepted model.AuthorizedOperation) error {
	t.operations[accepted.Operation.ID] = accepted.Operation
	return nil
}

func (t transaction) SetPhase(_ context.Context, id model.OperationID, fence ports.LeaseFence, change model.PhaseChange) error {
	if fence.Key.OperationID != id || change.Validate() != nil {
		return errcode.PLAN003
	}
	op := t.operations[id]
	op.Status = change
	op.Generation++
	t.operations[id] = op
	return nil
}

func (t transaction) Get(_ context.Context, id model.OperationID) (model.Operation, error) {
	return t.operations[id], nil
}

func (t transaction) InsertNotice(_ context.Context, notice ports.DispatchNotice) error {
	t.outbox = append(t.outbox, notice)
	return nil
}

type planStore struct{}

func (planStore) InTenant(tx ports.TenantTx) (plans.Rows, error) {
	return planRows{tx.(transaction).state}, nil
}

type planRows struct{ *state }

func (r planRows) Boundary(_ context.Context, subject ports.Principal, action model.Action, resource ports.ScopedResource, _ json.RawMessage) (plans.Boundary, error) {
	rule, _ := policy.Lookup(action)
	credential := policy.AI
	if subject.Kind() == model.SubjectHuman {
		credential = policy.Human
	}
	resource.Resource.Generation = r.snapshot.Generation
	if resource.Resource.ID == otherTarget {
		resource.Resource.Generation = r.otherGeneration
	}
	if action == deploy.ResolveHeldAction {
		resource.Resource.Generation = r.operations[model.OperationID(resource.Resource.ID)].Generation
	}
	return plans.Boundary{
		Resource: resource, Policy: ports.PolicySnapshot{Generation: r.policyGeneration, Risk: rule.Risk},
		TrustGeneration: 1,
		Access: policy.Access{
			Subject: subject, Scope: scopeRef, Credential: credential, MFA: true, Revoked: subject.ID() == r.revoked,
			Generation: r.policyGeneration, Permissions: []string{"releases:write", "human-mfa", "human-fresh-mfa"},
			Tools: []string{"deploy"}, MaxRisk: model.RiskDestructive, AllowUnprotectedChange: true,
		},
	}, nil
}

func (r planRows) LockIdempotency(_ context.Context, ref plans.IdempotencyRef, _ time.Time) (plans.IdempotencyRecord, error) {
	return r.idempotency[ref], nil
}

func (r planRows) PutIdempotency(_ context.Context, ref plans.IdempotencyRef, record plans.IdempotencyRecord) error {
	r.idempotency[ref] = record
	return nil
}

func (r planRows) Metadata(_ context.Context, id model.PlanID) (plans.Metadata, error) {
	return r.meta[id], nil
}

func (r planRows) InsertMetadata(_ context.Context, id model.PlanID, meta plans.Metadata) error {
	r.meta[id] = meta
	return nil
}

func (r planRows) SetPhase(_ context.Context, id model.PlanID, phase model.PlanPhase) error {
	plan := r.plans[id]
	plan.Phase = phase
	r.plans[id] = plan
	return nil
}

func (r planRows) Pending(_ context.Context, subject model.SubjectID) ([]plans.Pending, error) {
	var result []plans.Pending
	for id, slot := range r.pending {
		if plan := r.plans[id]; plan.Subject == subject {
			result = append(result, plans.Pending{Plan: plan, Slot: slot, Resource: r.meta[id].Resource})
		}
	}
	return result, nil
}

func (r planRows) PutPending(_ context.Context, _ model.SubjectID, id model.PlanID, slot int) error {
	r.pending[id] = slot
	return nil
}

func (r planRows) DeletePending(_ context.Context, id model.PlanID) error {
	delete(r.pending, id)
	return nil
}

func (r planRows) ApprovalForPlan(_ context.Context, id model.PlanID) (plans.Approval, error) {
	return r.approvals[id], nil
}

func (r planRows) InsertApproval(_ context.Context, approval plans.Approval) error {
	r.approvals[approval.PlanID] = approval
	return nil
}

func (r planRows) DecideApproval(_ context.Context, id model.PlanID, decider model.SubjectID, receipt ports.StepUpReceipt, deny bool) error {
	approval := r.approvals[id]
	approval.Decider, approval.Receipt, approval.Denied = decider, receipt, deny
	r.approvals[id] = approval
	return nil
}

func (r planRows) ConsumeApproval(_ context.Context, _ work.ID, id model.PlanID) error {
	approval := r.approvals[id]
	approval.Consumed = true
	r.approvals[id] = approval
	return nil
}

func (planRows) LockOrganizationForApply(context.Context) error { return nil }

func (planRows) CheckApplyLimit(context.Context, model.SubjectID, time.Time) error { return nil }
func (planRows) RecordAcceptance(context.Context, model.OperationID) error         { return nil }

type deploymentRows struct{}

func (deploymentRows) ResolveDeployment(_ context.Context, tx ports.TenantTx, resource ports.ScopedResource, _ deploy.Request) (deploy.Snapshot, error) {
	t := tx.(transaction)
	snapshot := t.snapshot
	if resource.Resource.ID == otherTarget {
		snapshot.Generation = t.otherGeneration
	}
	return snapshot, nil
}

func (deploymentRows) InsertReview(_ context.Context, tx ports.TenantTx, plan model.PlanID, review deploy.Review) error {
	tx.(transaction).reviews[plan] = review
	return nil
}

func (deploymentRows) DeploymentReview(_ context.Context, tx ports.TenantTx, plan model.PlanID) (deploy.Review, error) {
	return tx.(transaction).reviews[plan], nil
}

func (deploymentRows) AcceptDeployment(_ context.Context, tx ports.TenantTx, _ model.ChangePlan, resource ports.ScopedResource, review deploy.Review) error {
	t := tx.(transaction)
	if t.denyAccept {
		return errcode.PLATFORM001
	}
	if resource.Resource.ID == otherTarget {
		t.otherGeneration++
	} else {
		t.snapshot.Generation++
	}
	t.approvedStep = review.Steps[0]
	t.liveStep = review.Steps[0].Step
	return nil
}

func (deploymentRows) LockStep(_ context.Context, tx ports.TenantTx, fence ports.LeaseFence) (deploy.StepBoundary, error) {
	t := tx.(transaction)
	return deploy.StepBoundary{
		Operation: t.operations[fence.Key.OperationID], Approved: t.approvedStep, Current: t.liveStep,
		AcceptedPolicyGeneration: t.meta[t.operations[fence.Key.OperationID].PlanID].PolicyGeneration,
		CurrentPolicyGeneration:  t.policyGeneration,
	}, nil
}

func (deploymentRows) ResolveHeld(_ context.Context, tx ports.TenantTx, resource ports.ScopedResource, _ deploy.ResolveRequest) (deploy.HeldSnapshot, error) {
	t := tx.(transaction)
	step := t.liveStep
	review, err := deploy.Analyze(deploy.Vector{}, deploy.Vector{}, []deploy.Step{step})
	if err != nil {
		return deploy.HeldSnapshot{}, err
	}
	digest, err := review.Digest()
	return deploy.HeldSnapshot{
		Operation:      t.operations[model.OperationID(resource.Resource.ID)],
		EffectEvidence: t.heldEvidence, CurrentReview: digest,
		Approved: t.approvedStep, Current: review.Steps[0],
	}, err
}

func (deploymentRows) AcceptResolution(_ context.Context, tx ports.TenantTx, _ model.ChangePlan, snapshot deploy.HeldSnapshot, request deploy.ResolveRequest) error {
	t := tx.(transaction)
	op := snapshot.Operation
	op.Status = model.PhaseChange{Phase: model.OperationQueued}
	op.Generation++
	t.operations[op.ID] = op
	if request.Resolution == deploy.Retry {
		t.approvedStep = snapshot.Current
	}
	return nil
}

type stepUp struct {
	ports.StepUpAuthenticator
	clock *testkit.Clock
}

func (s stepUp) ConsumeInTx(_ context.Context, tx ports.TenantTx, session ports.HumanSession, intent ports.ActionIntent, _ ports.StepUpToken) (ports.StepUpReceipt, error) {
	t := tx.(transaction)
	if session.Subject != t.PrincipalID() || t.scope.Subject().Kind() != model.SubjectHuman || !t.proofs[intent] {
		return ports.StepUpReceipt{}, errcode.AUTH003
	}
	delete(t.proofs, intent)
	return ports.StepUpReceipt{ChallengeID: model.ChallengeID{7}, ConsumedAt: s.clock.Now()}, nil
}

func (f fixture) confirm(_ context.Context, tx ports.TenantTx, plan model.ChangePlan, generation work.Generation, changes int, value secretvalue.Value) error {
	t := tx.(transaction)
	if plan.Risk != model.RiskSensitive || generation != t.policyGeneration || changes != 1 ||
		!t.confirmationExpiry.After(f.clock.Now()) ||
		value.Reveal(func([]byte) error { return nil }) != nil {
		return errcode.APPROVAL002
	}
	if t.confirmed {
		return errcode.APPROVAL003
	}
	t.confirmed = true
	return nil
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	f := fixture{
		ai: subjectScope(t, 11, model.SubjectAutomation), otherAI: subjectScope(t, 12, model.SubjectAutomation),
		human: subjectScope(t, 13, model.SubjectHuman),
		clock: testkit.NewClock(time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)),
	}
	f.repo = &repository{state: state{
		plans: make(map[model.PlanID]model.ChangePlan), meta: make(map[model.PlanID]plans.Metadata),
		idempotency: make(map[plans.IdempotencyRef]plans.IdempotencyRecord),
		reviews:     make(map[model.PlanID]deploy.Review), approvals: make(map[model.PlanID]plans.Approval),
		pending: make(map[model.PlanID]int), operations: make(map[model.OperationID]model.Operation),
		proofs:           make(map[ports.ActionIntent]bool),
		policyGeneration: 1, otherGeneration: 1, heldEvidence: work.Digest{57},
		confirmationExpiry: f.clock.Now().Add(time.Minute),
		snapshot: deploy.Snapshot{
			Generation: 1,
			Desired:    deploy.Vector{Source: 1, Image: work.Digest{9}, Config: 1},
			Steps:      []deploy.Step{{Stage: deploy.Shift, EffectDigest: work.Digest{10}}},
		},
	}}
	store := deploy.Store{Plans: planStore{}, Deployments: deploymentRows{}, Held: deploymentRows{}}
	keyBytes := work.Digest{1}
	key := secretvalue.New(keyBytes[:])
	defer key.Destroy()
	service, err := plans.New(ports.RepositoryStub{Tenant: f.repo.tenant}, store, store.Registry(nil), f.repo, f.clock,
		id.Random{}, stepUp{clock: f.clock}, f.confirm, key)
	if err != nil {
		t.Fatal(err)
	}
	f.service = service
	return f
}

func subjectScope(t *testing.T, id byte, kind model.SubjectKind) model.TenantScope {
	t.Helper()
	subject, err := model.NewSubject(model.SubjectID{id}, kind)
	if err != nil {
		t.Fatal(err)
	}
	scope, err := model.NewTenantScope(subject, work.ScopeEnvironment, scopeRef)
	if err != nil {
		t.Fatal(err)
	}
	return scope
}

func createRequest(scope model.TenantScope, app work.ID, generation work.Generation, counter int) plans.CreateRequest {
	revision := work.ID{7}
	return plans.CreateRequest{
		Scope: scope, RequestID: fixtureRequest, Action: deploy.Action, Target: app,
		Input:          deploy.Request{BaseGeneration: generation, RevisionRef: &revision},
		IdempotencyKey: fmt.Sprintf("create-deploy-%08d", counter),
	}
}

func (f fixture) create(t *testing.T, request plans.CreateRequest) model.ChangePlan {
	t.Helper()
	p, err := f.service.Create(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func applyRequest(scope model.TenantScope, plan model.ChangePlan, counter int) plans.ApplyRequest {
	return plans.ApplyRequest{
		Scope: scope, RequestID: fixtureRequest, PlanID: plan.ID, IfMatch: plans.ETag(plan.Digest),
		IdempotencyKey: fmt.Sprintf("apply-deploy-%08d", counter),
	}
}
