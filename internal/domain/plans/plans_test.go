package plans_test

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/domain/audit"
	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/domain/policy"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/testkit"
)

const action = "planAppDeploy"

var (
	requestID = model.RequestID{9}
	ref       = model.ScopeRef{InstallationID: work.ID{1}, OrganizationID: work.ID{2}, ProjectID: work.ID{3}, EnvironmentID: work.ID{4}}
	errAudit  = errors.New("audit write failed")
)

type planRepo struct {
	state  *state
	denied []ports.DeniedAudit
}

type state struct {
	tools        []string
	irreversible bool
	plans        map[model.PlanID]model.ChangePlan
	metadata     map[model.PlanID]plans.Metadata
	keys         map[plans.IdempotencyRef]plans.IdempotencyRecord
	approvals    map[model.PlanID]plans.Approval
	slots        map[model.PlanID]int
	operations   map[model.OperationID]model.Operation
	outbox       []ports.DispatchNotice
	audit        []ports.AuditRecord
	generation   work.Generation
	killed       bool
	failAudit    bool
	proofUsed    bool
	// approvalWait runs when the approval row is read, standing in for the time spent waiting on its lock.
	approvalWait func()
}

func (p *planRepo) inTenant(ctx context.Context, scope model.TenantScope, _ ports.TxMode, run func(context.Context, ports.TenantTx) error) error {
	copy := *p.state
	copy.plans = maps.Clone(copy.plans)
	copy.metadata = maps.Clone(copy.metadata)
	copy.keys = maps.Clone(copy.keys)
	copy.approvals = maps.Clone(copy.approvals)
	copy.slots = maps.Clone(copy.slots)
	copy.operations = maps.Clone(copy.operations)
	copy.outbox = slices.Clone(copy.outbox)
	copy.audit = slices.Clone(copy.audit)
	if err := run(ctx, tx{scope: scope, state: &copy}); err != nil {
		return err
	}
	p.state = &copy
	return nil
}

type tx struct {
	ports.TenantTx
	scope model.TenantScope
	*state
}

func (t tx) Scope() model.TenantScope        { return t.scope }
func (t tx) Session() ports.RLSSession       { return t }
func (t tx) PrincipalID() model.SubjectID    { return t.scope.Subject().ID() }
func (tx) TraceID() model.RequestID          { return requestID }
func (t tx) Plans() ports.PlanRows           { return t }
func (t tx) Operations() ports.OperationRows { return t }
func (t tx) Outbox() ports.OutboxRows        { return t }

func (t tx) GetForApply(_ context.Context, id model.PlanID) (model.ChangePlan, error) {
	return t.plans[id], nil
}
func (t tx) Insert(_ context.Context, plan model.ChangePlan) error {
	t.plans[plan.ID] = plan
	return nil
}

func (t tx) Consume(ctx context.Context, evidence model.ConsumeEvidence) error {
	return (planRows{state: t.state}).SetPhase(ctx, evidence.PlanID, model.PlanApplied)
}

func (t tx) Get(_ context.Context, id model.OperationID) (model.Operation, error) {
	return t.operations[id], nil
}
func (t tx) InsertAuthorized(_ context.Context, authorized model.AuthorizedOperation) error {
	t.operations[authorized.Operation.ID] = authorized.Operation
	return nil
}

func (tx) SetPhase(context.Context, model.OperationID, ports.LeaseFence, model.PhaseChange) error {
	panic("unexpected execution transition")
}

func (t tx) InsertNotice(_ context.Context, notice ports.DispatchNotice) error {
	t.outbox = append(t.outbox, notice)
	return nil
}

type planStore struct{}

func (planStore) InTenant(transaction ports.TenantTx) (plans.Rows, error) {
	current := transaction.(tx)
	return planRows{state: current.state, session: current.scope.Subject()}, nil
}

// planRows mirrors the PostgreSQL boundary: a human's access is only read through that human's session.
type planRows struct {
	*state
	session ports.Principal
}

func (r planRows) Boundary(_ context.Context, principal ports.Principal, action model.Action, resource ports.ScopedResource, _ json.RawMessage) (plans.Boundary, error) {
	if principal.Kind() == model.SubjectHuman && principal != r.session {
		return plans.Boundary{}, errcode.AUTH002
	}
	rule, _ := policy.Lookup(action)
	credential := policy.AI
	if principal.Kind() == model.SubjectHuman {
		credential = policy.Human
	}
	tools := r.tools
	if tools == nil {
		tools = []string{"deploy"}
	}
	resource.Resource.Generation = r.generation
	if r.irreversible && action == "planAppDeploy" {
		rule.Risk = model.RiskDestructive
	}
	return plans.Boundary{
		Irreversible: r.irreversible && action == "planAppDeploy",
		Access: policy.Access{
			Subject: principal, Scope: ref, Credential: credential,
			Permissions: []string{"releases:write", "human-fresh-mfa", "secrets:write-value", "backups:write"}, Tools: tools,
			MaxRisk: model.RiskDestructive, Generation: 1, MFA: true, AIWriteDisabled: r.killed,
		},
		Resource: resource, Policy: ports.PolicySnapshot{Risk: rule.Risk, Generation: 1}, TrustGeneration: 1,
		DiffDigest: work.Digest{2}, Changes: []plans.ChangeUnit{{Target: work.ID{3}, Transition: action}},
	}, nil
}

func (r planRows) LockIdempotency(_ context.Context, ref plans.IdempotencyRef, _ time.Time) (plans.IdempotencyRecord, error) {
	return r.keys[ref], nil
}

func (r planRows) PutIdempotency(_ context.Context, ref plans.IdempotencyRef, value plans.IdempotencyRecord) error {
	r.keys[ref] = value
	return nil
}

func (r planRows) Metadata(_ context.Context, id model.PlanID) (plans.Metadata, error) {
	return r.metadata[id], nil
}
func (r planRows) InsertMetadata(_ context.Context, id model.PlanID, meta plans.Metadata) error {
	r.metadata[id] = meta
	return nil
}

func (r planRows) SetPhase(_ context.Context, id model.PlanID, phase model.PlanPhase) error {
	plan := r.plans[id]
	plan.Phase = phase
	r.plans[id] = plan
	return nil
}

func (r planRows) Pending(_ context.Context, principal model.SubjectID) ([]plans.Pending, error) {
	var pending []plans.Pending
	for id, slot := range r.slots {
		plan := r.plans[id]
		if plan.Subject == principal {
			pending = append(pending, plans.Pending{Plan: plan, Resource: r.metadata[id].Resource, Slot: slot})
		}
	}
	return pending, nil
}

func (r planRows) PutPending(_ context.Context, _ model.SubjectID, id model.PlanID, slot int) error {
	r.slots[id] = slot
	return nil
}

func (r planRows) DeletePending(_ context.Context, id model.PlanID) error {
	delete(r.slots, id)
	return nil
}

func (r planRows) ApprovalForPlan(_ context.Context, id model.PlanID) (plans.Approval, error) {
	if r.approvalWait != nil {
		r.approvalWait()
	}
	return r.approvals[id], nil
}
func (r planRows) InsertApproval(_ context.Context, approval plans.Approval) error {
	r.approvals[approval.PlanID] = approval
	return nil
}

func (r planRows) DecideApproval(_ context.Context, id model.PlanID, decider model.SubjectID, receipt ports.StepUpReceipt, deny bool) error {
	approval := r.approvals[id]
	approval.Decider = decider
	approval.Receipt = receipt
	approval.Denied = deny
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

func (planRows) CheckActiveOperations(context.Context, model.SubjectID) error { return nil }
func (planRows) RecordAcceptance(context.Context, model.OperationID) error    { return nil }

func (p *planRepo) AppendInTx(_ context.Context, transaction ports.TenantTx, event ports.AuditRecord) error {
	state := transaction.(tx).state
	if state.failAudit {
		return errAudit
	}
	state.audit = append(state.audit, event)
	return nil
}

func (p *planRepo) AppendDenied(_ context.Context, event ports.DeniedAudit) error {
	p.denied = append(p.denied, event)
	return nil
}

type mfa struct{ ports.StepUpAuthenticator }

func (mfa) ConsumeInTx(_ context.Context, transaction ports.TenantTx, session ports.HumanSession, intent ports.ActionIntent, _ ports.StepUpToken) (ports.StepUpReceipt, error) {
	tx := transaction.(tx)
	if session.Subject != tx.PrincipalID() || tx.proofUsed || intent.Digest == (work.Digest{}) {
		return ports.StepUpReceipt{}, errcode.AUTH003
	}
	tx.proofUsed = true
	return ports.StepUpReceipt{ChallengeID: model.ChallengeID{8}}, nil
}

type fixture struct {
	clock   *testkit.Clock
	repo    *planRepo
	service *plans.Service
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	p := &planRepo{state: &state{
		plans: make(map[model.PlanID]model.ChangePlan), metadata: make(map[model.PlanID]plans.Metadata),
		keys: make(map[plans.IdempotencyRef]plans.IdempotencyRecord), approvals: make(map[model.PlanID]plans.Approval),
		slots: make(map[model.PlanID]int), operations: make(map[model.OperationID]model.Operation), generation: 1,
	}}
	clock := testkit.NewClock(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	writer := audit.New(p, func(action model.Action) bool {
		_, ok := policy.Lookup(action)
		return ok
	})
	keyBytes := work.Digest{1}
	key := secretvalue.New(keyBytes[:])
	defer key.Destroy()
	accept := func(context.Context, ports.TenantTx, model.ChangePlan) error { return nil }
	registry := ports.PlanRegistryStub{action: accept, ports.PlanSecretSet: accept, "planBackupCreate": accept}
	confirm := func(context.Context, ports.TenantTx, model.ChangePlan, work.Generation, int, secretvalue.Value) error {
		return errcode.APPROVAL002
	}
	service, err := plans.New(ports.RepositoryStub{Tenant: p.inTenant}, planStore{}, registry, writer, clock, id.Random{}, mfa{}, confirm, key)
	requireError(t, err, nil)
	return fixture{clock: clock, repo: p, service: service}
}

func requireError(t *testing.T, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Fatalf("[mutation assertion] error = %v, want %v", got, want)
	}
}

func scopeFor(t *testing.T, subject byte, kind model.SubjectKind) model.TenantScope {
	t.Helper()
	principal, err := model.NewSubject(model.SubjectID{subject}, kind)
	requireError(t, err, nil)
	scope, err := model.NewTenantScope(principal, work.ScopeEnvironment, ref)
	requireError(t, err, nil)
	return scope
}

func createRequest(scope model.TenantScope, target byte, key string) plans.CreateRequest {
	return plans.CreateRequest{
		Scope: scope, RequestID: requestID, Action: action, Target: work.ID{target},
		Input: map[string]any{"replicas": 1, "secure": true}, IdempotencyKey: key,
	}
}

func (f fixture) create(t *testing.T, request plans.CreateRequest) model.ChangePlan {
	t.Helper()
	plan, err := f.service.Create(t.Context(), request)
	requireError(t, err, nil)
	return plan
}

func TestCreateChecksGenerationAndRollsBackFailedStaging(t *testing.T) {
	f := newFixture(t)
	req := createRequest(scopeFor(t, 14, model.SubjectHuman), 16, "staging-transaction")
	stale := work.Generation(2)
	req.ExpectedGeneration = &stale
	req.Stage = func(context.Context, ports.TenantTx, model.ChangePlan) error {
		t.Error("stale generation reached staging")
		return errAudit
	}
	_, err := f.service.Create(t.Context(), req)
	requireError(t, err, errcode.PLAN003)
	req.ExpectedGeneration = nil
	var staged model.PlanID
	req.Stage = func(_ context.Context, _ ports.TenantTx, plan model.ChangePlan) error {
		staged = plan.ID
		return errAudit
	}
	_, err = f.service.Create(t.Context(), req)
	requireError(t, err, errAudit)
	if staged == (model.PlanID{}) || len(f.repo.state.plans) != 0 || len(f.repo.state.keys) != 0 ||
		len(f.repo.state.audit) != 0 || len(f.repo.state.outbox) != 0 {
		t.Fatalf("failed staging left committed state: staged=%s plans=%d keys=%d audit=%d outbox=%d",
			work.ID(staged), len(f.repo.state.plans), len(f.repo.state.keys), len(f.repo.state.audit), len(f.repo.state.outbox))
	}
	req.Stage = nil
	req.PrepareInput = func(_ context.Context, transaction ports.TenantTx) (any, error) {
		if transaction.(tx).scope.Ref() != req.Scope.Ref() {
			t.Fatal("input was prepared under another scope")
		}
		return map[string]any{"replicas": 1}, nil
	}
	req.BindInput = func(planID work.ID) any { return map[string]string{"planRef": planID.String()} }
	plan := f.create(t, req)
	if plan.ID == staged || len(f.repo.state.plans) != 1 || len(f.repo.state.keys) != 1 {
		t.Fatalf("same idempotency key did not recover after staging failure: plan=%s", work.ID(plan.ID))
	}
	var bound map[string]string
	if err := json.Unmarshal(f.repo.state.metadata[plan.ID].Input, &bound); err != nil || bound["planRef"] != work.ID(plan.ID).String() {
		t.Fatalf("stored input does not bind the recovered plan: input=%v error=%v", bound, err)
	}
}

func TestIR1B01SlotsBoundToTokenActionAndTarget(t *testing.T) {
	f := newFixture(t)
	owner := scopeFor(t, 1, model.SubjectAutomation)
	first := f.create(t, createRequest(owner, 1, "first-key-123456789"))
	f.create(t, createRequest(owner, 2, "second-key-12345678"))
	f.create(t, createRequest(owner, 3, "third-key-123456789"))
	other := f.create(t, createRequest(scopeFor(t, 2, model.SubjectAutomation), 1, "other-key-12345678"))
	_, err := f.service.Create(t.Context(), createRequest(owner, 4, "fourth-key-12345678"))
	requireError(t, err, errcode.AI003)
	replacement := f.create(t, createRequest(owner, 1, "replacement-12345678"))
	state := f.repo.state
	if state.plans[first.ID].Phase != model.PlanSuperseded || state.plans[other.ID].Phase != model.PlanAwaitingApproval ||
		replacement.Phase != model.PlanAwaitingApproval || len(state.slots) != 4 {
		t.Fatal("pending-slot replacement escaped the token/action/target boundary")
	}
	f.clock.Advance(15 * time.Minute)
	f.create(t, createRequest(owner, 4, "fourth-key-12345678"))
	if f.repo.state.plans[replacement.ID].Phase != model.PlanExpired {
		t.Fatal("expired slot was not reclaimed")
	}
}

func TestIR1B01ApplyValidationApprovalAndReplay(t *testing.T) {
	f := newFixture(t)
	owner := scopeFor(t, 1, model.SubjectAutomation)
	request := createRequest(owner, 1, "plan-key-123456789")
	plan := f.create(t, request)
	if replay := f.create(t, request); replay.ID != plan.ID {
		t.Fatal("plan retry changed identifier")
	}
	request.Input = map[string]int{"replicas": 2}
	_, err := f.service.Create(t.Context(), request)
	requireError(t, err, errcode.PLAN004)

	apply := plans.ApplyRequest{Scope: owner, RequestID: requestID, PlanID: plan.ID, IdempotencyKey: "apply-key-12345678"}
	_, err = f.service.Apply(t.Context(), apply)
	requireError(t, err, errcode.PLAN006)
	apply.IfMatch = plans.ETag(work.Digest{4})
	_, err = f.service.Apply(t.Context(), apply)
	requireError(t, err, errcode.PLAN001)
	apply.IfMatch = plans.ETag(plan.Digest)
	invalid := apply
	invalid.IdempotencyKey = "short"
	_, err = f.service.Apply(t.Context(), invalid)
	requireError(t, err, errcode.REQ001)
	invalid = apply
	confirmation := secretvalue.New([]byte("fixture-confirmation"))
	defer confirmation.Destroy()
	invalid.ApprovalID, invalid.Confirmation = work.ID{1}, &confirmation
	_, err = f.service.Apply(t.Context(), invalid)
	requireError(t, err, errcode.REQ006)
	_, err = f.service.Apply(t.Context(), apply)
	requireError(t, err, errcode.APPROVAL001)
	f.approveAndApply(t, plan, apply)
}

func (f fixture) approve(t *testing.T, plan model.ChangePlan) work.ID {
	t.Helper()
	approver := scopeFor(t, 3, model.SubjectHuman)
	approval := f.repo.state.approvals[plan.ID]
	request := plans.ApprovalRequest{
		Scope: approver, RequestID: requestID,
		Items: []plans.ApprovalItem{{ID: approval.ID, PlanID: plan.ID, Digest: plan.Digest}},
	}
	requireError(t, f.service.DecideApproval(t.Context(), request), errcode.AUTH003)
	request.Session.Subject = approver.Subject().ID()
	requireError(t, f.service.DecideApproval(t.Context(), request), nil)
	return approval.ID
}

func (f fixture) approveAndApply(t *testing.T, plan model.ChangePlan, apply plans.ApplyRequest) {
	t.Helper()
	apply.ApprovalID = f.approve(t, plan)
	f.repo.state.failAudit = true
	_, err := f.service.Apply(t.Context(), apply)
	requireError(t, err, errAudit)
	f.repo.state.failAudit = false
	if len(f.repo.state.operations) != 0 || f.repo.state.approvals[plan.ID].Consumed {
		t.Fatal("approval or operation was committed despite audit failure")
	}
	result, err := f.service.Apply(t.Context(), apply)
	requireError(t, err, nil)
	replay, err := f.service.Apply(t.Context(), apply)
	requireError(t, err, nil)
	if result.Operation.ID != replay.Operation.ID || !replay.Replayed || len(f.repo.state.outbox) != 1 ||
		!f.repo.state.approvals[plan.ID].Consumed {
		t.Fatal("retry produced a second acceptance or skipped approval consumption")
	}
	f.repo.state.killed = true
	_, err = f.service.Apply(t.Context(), apply)
	requireError(t, err, errcode.AI001)
}

// D-046: MCP applies without approvalRef, so the server binds the plan's own human approval exactly once.
func TestApplyWithoutRefBindsPlanApproval(t *testing.T) {
	f := newFixture(t)
	owner := scopeFor(t, 1, model.SubjectAutomation)
	plan := f.create(t, createRequest(owner, 1, "plan-key-123456789"))
	apply := plans.ApplyRequest{
		Scope: owner, RequestID: requestID, PlanID: plan.ID,
		IdempotencyKey: "apply-key-12345678", IfMatch: plans.ETag(plan.Digest),
	}
	_, err := f.service.Apply(t.Context(), apply)
	requireError(t, err, errcode.APPROVAL001)
	pending := f.repo.state.approvals[plan.ID]
	self := plans.ApprovalRequest{Scope: owner, RequestID: requestID, Session: ports.HumanSession{Subject: owner.Subject().ID()},
		Items: []plans.ApprovalItem{{ID: pending.ID, PlanID: plan.ID, Digest: plan.Digest}}}
	if err := f.service.DecideApproval(t.Context(), self); err == nil || f.repo.state.approvals[plan.ID] != pending {
		t.Fatalf("the plan's own automation subject approved it: %v", err)
	}
	f.approve(t, plan)
	approved := f.repo.state.approvals[plan.ID]
	for name, change := range map[string]func(*plans.Approval){
		"undecided":    func(a *plans.Approval) { a.Decider, a.Receipt = model.SubjectID{}, ports.StepUpReceipt{} },
		"denied":       func(a *plans.Approval) { a.Denied = true },
		"consumed":     func(a *plans.Approval) { a.Consumed = true },
		"expired":      func(a *plans.Approval) { a.ExpiresAt = f.clock.Now() },
		"other digest": func(a *plans.Approval) { a.Digest = work.Digest{7} },
		"other plan":   func(a *plans.Approval) { a.PlanID = model.PlanID{7} },
	} {
		changed := approved
		change(&changed)
		f.repo.state.approvals[plan.ID] = changed
		if _, err := f.service.Apply(t.Context(), apply); !errors.Is(err, errcode.APPROVAL001) {
			t.Errorf("[mutation assertion] %s approval: error = %v", name, err)
		}
	}
	f.repo.state.approvals[plan.ID] = approved
	apply.ApprovalID = work.ID{7}
	_, err = f.service.Apply(t.Context(), apply)
	requireError(t, err, errcode.APPROVAL001)
	apply.ApprovalID = work.ID{}
	_, err = f.service.Apply(t.Context(), apply)
	requireError(t, err, nil)
	if !f.repo.state.approvals[plan.ID].Consumed || len(f.repo.state.operations) != 1 {
		t.Fatal("binding did not consume the approval for exactly one operation")
	}
	apply.IdempotencyKey = "other-key-12345678"
	_, err = f.service.Apply(t.Context(), apply)
	requireError(t, err, errcode.PLAN005)
}

// R6AB-001 compares requester and approver identities even when their credential kinds differ.
func TestApprovalRejectsPlanCreator(t *testing.T) {
	for _, test := range []struct {
		action model.Action
		batch  bool
	}{{ports.PlanSecretSet, false}, {"planBackupCreate", false}, {"planBackupCreate", true}} {
		f := newFixture(t)
		f.repo.state.tools = []string{"config", "backups"}
		owner := scopeFor(t, 1, model.SubjectAutomation)
		decider := scopeFor(t, 1, model.SubjectHuman)
		request := createRequest(owner, 1, "creator-key-123456789")
		request.Action = test.action
		plan := f.create(t, request)
		if plan.Phase != model.PlanAwaitingApproval {
			t.Fatalf("%s: automation plan skipped approval", test.action)
		}
		pending, audits := f.repo.state.approvals[plan.ID], len(f.repo.state.audit)
		self := plans.ApprovalRequest{Scope: decider, RequestID: requestID, Batch: test.batch,
			Session: ports.HumanSession{Subject: decider.Subject().ID()},
			Items:   []plans.ApprovalItem{{ID: pending.ID, PlanID: plan.ID, Digest: plan.Digest}}}
		requireError(t, f.service.DecideApproval(t.Context(), self), errcode.AUTH002)
		if f.repo.state.approvals[plan.ID] != pending || f.repo.state.plans[plan.ID].Phase != model.PlanAwaitingApproval ||
			f.repo.state.proofUsed || len(f.repo.state.audit) != audits || len(f.repo.denied) != 1 {
			t.Fatalf("%s (batch %t): the creator's approval changed state", test.action, test.batch)
		}
		apply := plans.ApplyRequest{Scope: owner, RequestID: requestID, PlanID: plan.ID,
			IdempotencyKey: "apply-key-12345678", IfMatch: plans.ETag(plan.Digest)}
		_, err := f.service.Apply(t.Context(), apply)
		requireError(t, err, errcode.APPROVAL001)
		f.approve(t, plan)
		if _, err := f.service.Apply(t.Context(), apply); err != nil || !f.repo.state.approvals[plan.ID].Consumed {
			t.Fatalf("%s: another human's approval did not apply: %v", test.action, err)
		}
	}
}

func TestLegacyHumanApprovalIsRejected(t *testing.T) {
	f := newFixture(t)
	owner := scopeFor(t, 1, model.SubjectHuman)
	request := createRequest(owner, 1, "legacy-plan-12345678")
	request.Action = "planBackupCreate"
	plan := f.create(t, request)
	plan.Phase = model.PlanAwaitingApproval
	f.repo.state.plans[plan.ID] = plan
	pending := plans.Approval{ID: work.ID{10}, PlanID: plan.ID, Digest: plan.Digest, ExpiresAt: plan.ExpiresAt}
	f.repo.state.approvals[plan.ID] = pending
	approver := scopeFor(t, 3, model.SubjectHuman)
	decision := plans.ApprovalRequest{Scope: approver, RequestID: requestID,
		Session: ports.HumanSession{Subject: approver.Subject().ID()},
		Items:   []plans.ApprovalItem{{ID: pending.ID, PlanID: plan.ID, Digest: plan.Digest}},
	}
	for _, deny := range []bool{false, true} {
		decision.Deny = deny
		requireError(t, f.service.DecideApproval(t.Context(), decision), errcode.APPROVAL001)
	}
}

// R6AB-002: an apply that waited on the approval lock judges expiry by the time after the wait, not the
// time it started; the database repeats the comparison at the transition.
func TestApprovalExpiryReadAfterLockWait(t *testing.T) {
	for _, expiring := range []string{"approval", "plan"} {
		f := newFixture(t)
		owner := scopeFor(t, 1, model.SubjectAutomation)
		plan := f.create(t, createRequest(owner, 1, "plan-key-123456789"))
		f.approve(t, plan)
		approval := f.repo.state.approvals[plan.ID]
		deadline := plan.ExpiresAt
		if expiring == "plan" {
			approval.ExpiresAt = plan.ExpiresAt.Add(time.Hour)
		} else {
			deadline = plan.ExpiresAt.Add(-time.Minute)
			approval.ExpiresAt = deadline
		}
		f.repo.state.approvals[plan.ID] = approval
		f.repo.state.approvalWait = func() { f.clock.Advance(deadline.Sub(f.clock.Now())) }
		apply := plans.ApplyRequest{Scope: owner, RequestID: requestID, PlanID: plan.ID,
			IdempotencyKey: "apply-key-12345678", IfMatch: plans.ETag(plan.Digest)}
		if _, err := f.service.Apply(t.Context(), apply); !errors.Is(err, errcode.APPROVAL001) ||
			f.repo.state.approvals[plan.ID].Consumed || len(f.repo.state.operations) != 0 {
			t.Fatalf("[mutation assertion] %s expired during the lock wait: error = %v", expiring, err)
		}
	}
}

func TestIR1B01ApplyStaleExpiryAndWrongSubject(t *testing.T) {
	f := newFixture(t)
	owner := scopeFor(t, 1, model.SubjectAutomation)
	plan := f.create(t, createRequest(owner, 1, "plan-key-123456789"))
	app := plans.ApplyRequest{
		Scope: scopeFor(t, 2, model.SubjectAutomation), RequestID: requestID, PlanID: plan.ID,
		IdempotencyKey: "apply-key-12345678", IfMatch: plans.ETag(plan.Digest),
	}
	_, err := f.service.Apply(t.Context(), app)
	requireError(t, err, errcode.RES001)
	app.Scope = owner
	f.repo.state.generation++
	_, err = f.service.Apply(t.Context(), app)
	requireError(t, err, errcode.PLAN003)
	if f.repo.state.plans[plan.ID].Phase != model.PlanStale {
		t.Fatal("plan was not marked stale")
	}
	expiring := f.create(t, createRequest(owner, 1, "new-plan-123456789"))
	app.PlanID, app.IfMatch = expiring.ID, plans.ETag(expiring.Digest)
	f.clock.Advance(15 * time.Minute)
	_, err = f.service.Apply(t.Context(), app)
	requireError(t, err, errcode.PLAN002)
	if f.repo.state.plans[expiring.ID].Phase != model.PlanExpired {
		t.Fatal("plan was not marked expired")
	}
	if len(f.repo.state.operations) != 0 || len(f.repo.denied) != 1 {
		t.Fatal("denied requests changed operational state or escaped audit")
	}
}

func TestPlanReadAndDirectHumanApply(t *testing.T) {
	f := newFixture(t)
	owner := scopeFor(t, 1, model.SubjectHuman)
	plan := f.create(t, createRequest(owner, 4, "plan-key-123456789"))
	loaded, err := f.service.Get(t.Context(), owner, requestID, plan.ID)
	requireError(t, err, nil)
	if plan.ID != loaded.ID || loaded.Phase != model.PlanReady {
		t.Fatal("authorized human cannot read a ready plan")
	}
	_, err = f.service.Get(t.Context(), scopeFor(t, 2, model.SubjectHuman), requestID, plan.ID)
	requireError(t, err, errcode.RES001)
	app := plans.ApplyRequest{
		Scope: owner, RequestID: requestID, PlanID: plan.ID,
		IdempotencyKey: "apply-key-12345678", IfMatch: plans.ETag(plan.Digest),
	}
	app.ApprovalID = work.ID{1}
	_, err = f.service.Apply(t.Context(), app)
	requireError(t, err, errcode.REQ006)
	app.ApprovalID = work.ID{}
	_, err = f.service.Apply(t.Context(), app)
	requireError(t, err, nil)
	app.IdempotencyKey = "other-key-12345678"
	_, err = f.service.Apply(t.Context(), app)
	requireError(t, err, errcode.PLAN005)
}

func TestBatchApprovalRejectsPartialTransition(t *testing.T) {
	f := newFixture(t)
	owner := scopeFor(t, 1, model.SubjectAutomation)
	first := f.create(t, createRequest(owner, 1, "first-key-123456789"))
	second := f.create(t, createRequest(owner, 2, "second-key-12345678"))
	approver := scopeFor(t, 2, model.SubjectHuman)
	request := plans.ApprovalRequest{
		Scope: approver, RequestID: requestID, Session: ports.HumanSession{Subject: approver.Subject().ID()},
		Items: []plans.ApprovalItem{
			{ID: f.repo.state.approvals[first.ID].ID, PlanID: first.ID, Digest: first.Digest},
			{ID: f.repo.state.approvals[second.ID].ID, PlanID: second.ID, Digest: work.Digest{9}},
		},
	}
	requireError(t, f.service.DecideApproval(t.Context(), request), errcode.APPROVAL001)
	if len(f.repo.state.slots) != 2 || f.repo.state.proofUsed {
		t.Fatal("partial batch consumed evidence or released a slot")
	}
	request.Items[1].Digest = second.Digest
	requireError(t, f.service.DecideApproval(t.Context(), request), nil)
	if f.repo.state.plans[first.ID].Phase != model.PlanReady ||
		f.repo.state.plans[second.ID].Phase != model.PlanReady || len(f.repo.state.slots) != 0 {
		t.Fatal("approved batch did not transition together")
	}
}

func TestSingleItemBatchApprovalBindsActionAndReplay(t *testing.T) {
	f := newFixture(t)
	owner := scopeFor(t, 1, model.SubjectAutomation)
	plan := f.create(t, createRequest(owner, 1, "first-key-123456789"))
	approval := f.repo.state.approvals[plan.ID]
	approver := scopeFor(t, 2, model.SubjectHuman)
	items := []plans.ApprovalItem{{ID: approval.ID, PlanID: plan.ID, Digest: plan.Digest}}

	single, err := plans.ApprovalIntent(approver.Ref(), items, false)
	requireError(t, err, nil)
	batch, err := plans.ApprovalBatchIntent(approver.Ref(), items)
	requireError(t, err, nil)
	if single.Action != "approveApproval" || single.Resource.Resource.ID != approval.ID ||
		batch.Action != "approveApprovalBatch" || batch.Resource.Resource.ID != (work.ID{}) {
		t.Fatal("single and batch intents lost their action or resource binding")
	}

	request := plans.ApprovalRequest{
		Scope: approver, RequestID: requestID, Session: ports.HumanSession{Subject: approver.Subject().ID()},
		Items: items, Batch: true, IdempotencyKey: "batch-approval-key-1234",
	}
	requireError(t, f.service.DecideApproval(t.Context(), request), nil)
	audits := len(f.repo.state.audit)
	requireError(t, f.service.DecideApproval(t.Context(), request), nil)
	if len(f.repo.state.audit) != audits || f.repo.state.plans[plan.ID].Phase != model.PlanReady {
		t.Fatal("batch replay changed the plan or appended a second audit")
	}
	request.Items[0].Digest = work.Digest{9}
	requireError(t, f.service.DecideApproval(t.Context(), request), errcode.PLAN004)
}

func TestAuthorizedDenialIsTerminal(t *testing.T) {
	f := newFixture(t)
	owner := scopeFor(t, 1, model.SubjectAutomation)
	plan := f.create(t, createRequest(owner, 1, "first-key-123456789"))
	approver := scopeFor(t, 2, model.SubjectHuman)
	approval := f.repo.state.approvals[plan.ID]
	request := plans.ApprovalRequest{
		Scope: approver, RequestID: requestID, Session: ports.HumanSession{Subject: approver.Subject().ID()}, Deny: true,
		Items: []plans.ApprovalItem{{ID: approval.ID, PlanID: plan.ID, Digest: plan.Digest}},
	}
	requireError(t, f.service.DecideApproval(t.Context(), request), nil)
	_, err := f.service.Apply(t.Context(), plans.ApplyRequest{
		Scope: owner, RequestID: requestID, PlanID: plan.ID, IfMatch: plans.ETag(plan.Digest),
		IdempotencyKey: "apply-key-12345678", ApprovalID: approval.ID,
	})
	requireError(t, err, errcode.PLAN007)
}

func TestIrreversibleHumanApplyConsumesFreshProof(t *testing.T) {
	f := newFixture(t)
	f.repo.state.irreversible = true
	owner := scopeFor(t, 1, model.SubjectHuman)
	plan := f.create(t, createRequest(owner, 1, "plan-key-123456789"))
	app := plans.ApplyRequest{
		Scope: owner, RequestID: requestID, PlanID: plan.ID, IfMatch: plans.ETag(plan.Digest), IdempotencyKey: "apply-key-12345678",
	}
	_, err := f.service.Apply(t.Context(), app)
	requireError(t, err, errcode.AUTH003)
	app.Session.Subject = owner.Subject().ID()
	_, err = f.service.Apply(t.Context(), app)
	requireError(t, err, nil)
	if !f.repo.state.proofUsed {
		t.Fatal("irreversible change was accepted without consuming an action-bound proof")
	}
}

func TestApprovalReplayBindsDecisionAndDoesNotConsumeProofTwice(t *testing.T) {
	f := newFixture(t)
	owner := scopeFor(t, 1, model.SubjectAutomation)
	approver := scopeFor(t, 2, model.SubjectHuman)
	plan := f.create(t, createRequest(owner, 1, "plan-key-123456789"))
	approval := f.repo.state.approvals[plan.ID]
	request := plans.ApprovalRequest{
		Scope: approver, RequestID: requestID, Session: ports.HumanSession{Subject: approver.Subject().ID()},
		Items:          []plans.ApprovalItem{{ID: approval.ID, PlanID: plan.ID, Digest: plan.Digest}},
		IdempotencyKey: "short",
	}
	requireError(t, f.service.DecideApproval(t.Context(), request), errcode.REQ001)
	if f.repo.state.proofUsed {
		t.Fatal("invalid replay key consumed the approval proof")
	}
	request.IdempotencyKey = "approve-key-12345678"
	requireError(t, f.service.DecideApproval(t.Context(), request), nil)
	audits := len(f.repo.state.audit)
	requireError(t, f.service.DecideApproval(t.Context(), request), nil)
	if len(f.repo.state.audit) != audits || !f.repo.state.proofUsed {
		t.Fatal("replay repeated the approval transition")
	}
	request.Items[0].Digest[0] ^= 1
	requireError(t, f.service.DecideApproval(t.Context(), request), errcode.PLAN004)
}

func TestBatchApprovalIdempotency(t *testing.T) {
	f := newFixture(t)
	owner := scopeFor(t, 1, model.SubjectAutomation)
	first := f.create(t, createRequest(owner, 1, "first-key-123456789"))
	second := f.create(t, createRequest(owner, 2, "second-key-12345678"))
	approver := scopeFor(t, 2, model.SubjectHuman)
	request := plans.ApprovalRequest{
		Scope: approver, RequestID: requestID, Session: ports.HumanSession{Subject: approver.Subject().ID()},
		Items: []plans.ApprovalItem{
			{ID: f.repo.state.approvals[first.ID].ID, PlanID: first.ID, Digest: first.Digest},
			{ID: f.repo.state.approvals[second.ID].ID, PlanID: second.ID, Digest: second.Digest},
		},
		IdempotencyKey: "short",
	}
	requireError(t, f.service.DecideApproval(t.Context(), request), errcode.REQ001)
	if f.repo.state.proofUsed || len(f.repo.state.slots) != 2 {
		t.Fatal("invalid idempotency key consumed proof or released pending slots")
	}

	request.IdempotencyKey = "approval-key-12345678"
	requireError(t, f.service.DecideApproval(t.Context(), request), nil)
	state := f.repo.state
	if !state.proofUsed || len(state.slots) != 0 ||
		state.plans[first.ID].Phase != model.PlanReady || state.plans[second.ID].Phase != model.PlanReady {
		t.Fatal("initial approval did not consume proof and transition both plans")
	}

	request.Items[0], request.Items[1] = request.Items[1], request.Items[0]
	requireError(t, f.service.DecideApproval(t.Context(), request), nil)
	if len(f.repo.state.keys) != len(state.keys) || len(f.repo.state.audit) != len(state.audit) ||
		!maps.Equal(f.repo.state.approvals, state.approvals) {
		t.Fatal("reordered replay changed persisted approvals, audit or idempotency state")
	}

	request.Items[0].Digest = work.Digest{9}
	requireError(t, f.service.DecideApproval(t.Context(), request), errcode.PLAN004)
	request.Items[0].Digest = second.Digest
	f.clock.Advance(24 * time.Hour)
	requireError(t, f.service.DecideApproval(t.Context(), request), errcode.APPROVAL001)
}

func TestAIPlanReadWhileWritesDisabled(t *testing.T) {
	f := newFixture(t)
	owner := scopeFor(t, 1, model.SubjectAutomation)
	plan := f.create(t, createRequest(owner, 4, "plan-key-123456789"))
	f.repo.state.killed = true

	read, err := f.service.Get(t.Context(), owner, requestID, plan.ID)
	requireError(t, err, nil)
	if read.ID != plan.ID {
		t.Fatal("AI owner could not read its plan during the kill switch")
	}
	f.repo.state.tools = []string{"backups"}
	_, err = f.service.Get(t.Context(), owner, requestID, plan.ID)
	requireError(t, err, errcode.AI002)
	f.repo.state.tools = []string{"read"}
	_, err = f.service.Get(t.Context(), owner, requestID, plan.ID)
	requireError(t, err, nil)
	f.repo.state.tools = []string{"deploy"}
	_, err = f.service.Get(t.Context(), scopeFor(t, 2, model.SubjectAutomation), requestID, plan.ID)
	requireError(t, err, errcode.RES001)
	_, err = f.service.Apply(t.Context(), plans.ApplyRequest{
		Scope: owner, RequestID: requestID, PlanID: plan.ID,
		IdempotencyKey: "apply-key-12345678", IfMatch: plans.ETag(plan.Digest),
	})
	requireError(t, err, errcode.AI001)
}
