package deploy

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/domain/policy"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

type boundaryProbe struct {
	plans.Rows
	boundary   plans.Boundary
	meta       plans.Metadata
	review     Review
	deployment Snapshot
	held       HeldSnapshot
	step       StepBoundary
	applied    bool
	resolved   bool
	err        error
}

func (p *boundaryProbe) InTenant(ports.TenantTx) (plans.Rows, error) { return p, p.err }
func (p *boundaryProbe) Boundary(context.Context, ports.Principal, model.Action, ports.ScopedResource, json.RawMessage) (plans.Boundary, error) {
	return p.boundary, p.err
}

func (p *boundaryProbe) InsertMetadata(_ context.Context, _ model.PlanID, metadata plans.Metadata) error {
	p.meta = metadata
	return p.err
}

func (p *boundaryProbe) Metadata(context.Context, model.PlanID) (plans.Metadata, error) {
	return p.meta, p.err
}

func (p *boundaryProbe) ResolveDeployment(context.Context, ports.TenantTx, ports.ScopedResource, Request) (Snapshot, error) {
	return p.deployment, p.err
}

func (p *boundaryProbe) InsertReview(_ context.Context, _ ports.TenantTx, _ model.PlanID, review Review) error {
	p.review = review
	return p.err
}

func (p *boundaryProbe) DeploymentReview(context.Context, ports.TenantTx, model.PlanID) (Review, error) {
	return p.review, p.err
}

func (p *boundaryProbe) AcceptDeployment(context.Context, ports.TenantTx, model.ChangePlan, ports.ScopedResource, Review) error {
	p.applied = true
	return p.err
}

func (p *boundaryProbe) ResolveHeld(context.Context, ports.TenantTx, ports.ScopedResource, ResolveRequest) (HeldSnapshot, error) {
	return p.held, p.err
}

func (p *boundaryProbe) AcceptResolution(context.Context, ports.TenantTx, model.ChangePlan, HeldSnapshot, ResolveRequest) error {
	p.resolved = true
	return p.err
}

func (p *boundaryProbe) LockStep(context.Context, ports.TenantTx, ports.LeaseFence) (StepBoundary, error) {
	return p.step, p.err
}

func newProbe(t *testing.T, target work.ID) *boundaryProbe {
	t.Helper()
	subject, err := model.NewSubject(model.SubjectID{9}, model.SubjectHuman)
	assertError(t, err, nil)
	ref := model.ScopeRef{InstallationID: work.ID{1}, OrganizationID: work.ID{2}, ProjectID: work.ID{3}, EnvironmentID: work.ID{4}}
	return &boundaryProbe{
		boundary: plans.Boundary{
			Resource: ports.ScopedResource{Scope: ref, Resource: work.ResourceRef{ID: target, Generation: 2}},
			Access: policy.Access{Subject: subject, Scope: ref, Credential: policy.Human,
				Permissions: []string{"releases:write", "human-mfa"}, MFA: true, Generation: 1},
			Policy: ports.PolicySnapshot{Generation: 1}, TrustGeneration: 1,
		},
		deployment: Snapshot{Generation: 2, Desired: Vector{Source: 5, Image: work.Digest{6}},
			Steps: []Step{{Stage: Shift, EffectDigest: work.Digest{7}}}},
	}
}

func assertError(t *testing.T, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func toInput(t *testing.T, value any) json.RawMessage {
	t.Helper()
	input, err := plans.CanonicalInput(value)
	assertError(t, err, nil)
	return input
}

func TestStoreStagesOnlyTheReviewedDeployment(t *testing.T) {
	target := work.ID{2}
	p := newProbe(t, target)
	store := Store{Plans: p, Deployments: p}
	rows, err := store.InTenant(nil)
	assertError(t, err, nil)
	other := model.Action("planAppRestart")
	evidence := rows.(plans.EvidencePolicy)
	if !evidence.AllowApprovedIrreversible(Action) || evidence.AllowApprovedIrreversible(other) ||
		!evidence.RequireApplyMFA(ResolveHeldAction) || evidence.RequireApplyMFA(other) {
		t.Fatal("evidence policy leaked across actions")
	}
	subject, resource := p.boundary.Access.Subject, p.boundary.Resource
	request := Request{BaseGeneration: 2, OCI: &OCIInput{Digest: "sha256:" + p.deployment.Desired.Image.String()}, PlacementRefs: []work.ID{{11}}}
	boundary, err := rows.Boundary(t.Context(), subject, Action, resource, toInput(t, request))
	assertError(t, err, nil)
	plan := model.ChangePlan{ID: model.PlanID{3}, Action: Action}
	meta := plans.Metadata{DiffDigest: boundary.DiffDigest, Resource: boundary.Resource}
	assertError(t, rows.InsertMetadata(t.Context(), plan.ID, meta), nil)
	handler, ok := store.Registry(nil).Lookup(Action)
	if !ok {
		t.Fatal("deployment handler missing")
	}
	p.review.Desired.Config++
	assertError(t, handler(t.Context(), nil, plan), errcode.PLATFORM001)
	if p.applied {
		t.Fatal("corrupt review was staged")
	}
	p.review.Desired.Config--
	assertError(t, handler(t.Context(), nil, plan), nil)
	if !p.applied || len(p.review.Changes) != 2 || boundary.Policy.Risk != model.RiskChange {
		t.Fatal("staged deployment has incomplete review")
	}
	fallback := ports.PlanRegistryStub{other: handler}
	if _, ok := store.Registry(fallback).Lookup(other); !ok {
		t.Fatal("fallback registry was discarded")
	}
	if _, ok := store.Registry(nil).Lookup(other); ok {
		t.Fatal("unknown action was registered")
	}
}

func TestStoreRejectsInconsistentDeployment(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*boundaryProbe, *Request)
		want error
	}{
		{"unknown target", func(p *boundaryProbe, _ *Request) { p.boundary.Resource.Resource.ID = work.ID{77} }, errcode.RES001},
		{"revoked grant", func(p *boundaryProbe, _ *Request) { p.boundary.Access.Revoked = true }, errcode.AUTH002},
		{"stale snapshot", func(p *boundaryProbe, _ *Request) { p.deployment.Generation++ }, errcode.PLAN003},
		{"wrong OCI digest", func(p *boundaryProbe, r *Request) {
			r.OCI, r.RevisionRef = &OCIInput{Digest: "sha256:" + (work.Digest{12}).String()}, nil
		}, errcode.PLAN003},
		{"invalid placements", func(_ *boundaryProbe, r *Request) { r.PlacementRefs = []work.ID{{8}, {8}} }, errcode.REQ006},
		{"invalid effects", func(p *boundaryProbe, _ *Request) { p.deployment.Steps = nil }, errcode.REQ006},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newProbe(t, work.ID{2})
			store := Store{Plans: p, Deployments: p}
			rows, err := store.InTenant(nil)
			assertError(t, err, nil)
			subject, resource := p.boundary.Access.Subject, p.boundary.Resource
			revision := work.ID{10}
			request := Request{BaseGeneration: 2, RevisionRef: &revision}
			tc.edit(p, &request)
			_, err = rows.Boundary(t.Context(), subject, Action, resource, toInput(t, request))
			assertError(t, err, tc.want)
		})
	}
}

func TestStoreBindsHeldResolutionToEffectEvidence(t *testing.T) {
	target := work.ID{15}
	p := newProbe(t, target)
	p.held = HeldSnapshot{
		Operation: model.Operation{
			ID: model.OperationID(target), Scope: p.boundary.Resource.Scope, Action: Action, Generation: 2,
			Status: model.PhaseChange{Phase: model.OperationHeld, Reason: model.ReasonPolicyChanged},
		},
		EffectEvidence: work.Digest{15}, CurrentReview: work.Digest{16},
	}
	store := Store{Plans: p, Held: p}
	rows, err := store.InTenant(nil)
	assertError(t, err, nil)
	resource, subject := p.boundary.Resource, p.boundary.Access.Subject
	raw := toInput(t, ResolveRequest{BaseGeneration: 2, Resolution: Retry, Reason: "reviewed effects"})
	boundary, err := rows.Boundary(t.Context(), subject, ResolveHeldAction, resource, raw)
	assertError(t, err, nil)
	plan := model.ChangePlan{ID: model.PlanID{4}, Action: ResolveHeldAction}
	meta := plans.Metadata{DiffDigest: boundary.DiffDigest, Resource: resource, Input: raw}
	assertError(t, rows.InsertMetadata(t.Context(), plan.ID, meta), nil)
	handler, ok := store.Registry(nil).Lookup(ResolveHeldAction)
	if !ok {
		t.Fatal("held handler missing")
	}
	p.held.EffectEvidence[0]++
	assertError(t, handler(t.Context(), nil, plan), errcode.PLAN003)
	if p.resolved {
		t.Fatal("changed effect was accepted")
	}
	p.held.EffectEvidence[0]--
	assertError(t, handler(t.Context(), nil, plan), nil)
	if !p.resolved {
		t.Fatal("reviewed resolution was not staged")
	}
}

type stepTransaction struct {
	ports.TenantTx
	ports.RLSSession
	ports.OperationRows
	scope  model.TenantScope
	change model.PhaseChange
}

func (t *stepTransaction) Scope() model.TenantScope        { return t.scope }
func (t *stepTransaction) Session() ports.RLSSession       { return t }
func (t *stepTransaction) Operations() ports.OperationRows { return t }
func (t *stepTransaction) SetPhase(_ context.Context, _ model.OperationID, _ ports.LeaseFence, change model.PhaseChange) error {
	t.change = change
	return nil
}

func TestCheckStepFailsClosed(t *testing.T) {
	p := newProbe(t, work.ID{2})
	scope, err := model.NewTenantScope(p.boundary.Access.Subject, work.ScopeEnvironment, p.boundary.Resource.Scope)
	assertError(t, err, nil)
	tx := &stepTransaction{scope: scope}
	id := model.OperationID{10}
	fence := ports.LeaseFence{Key: ports.StepKey{OrganizationID: scope.Ref().OrganizationID, OperationID: id, Step: 1}, Token: 1}
	step := Step{Stage: Shift, EffectDigest: work.Digest{11}}
	p.step = StepBoundary{
		Operation: model.Operation{ID: id, Scope: scope.Ref(), Action: Action, Status: model.PhaseChange{Phase: model.OperationQueued}},
		Current:   step, Approved: rate(step, false),
	}
	for _, tc := range []struct {
		name     string
		change   func(*boundaryProbe)
		want     bool
		wantErr  error
		wantHold bool
	}{
		{"reviewed", func(*boundaryProbe) {}, true, nil, false},
		{"public exposure", func(p *boundaryProbe) {
			p.step.Desired.Routes = map[work.ID]RouteVersion{{12}: {Generation: 2, Public: true}}
		}, false, nil, true},
		{"existing hold", func(p *boundaryProbe) { p.step.Operation.Status.Phase = model.OperationHeld }, false, nil, false},
		{"cancelled", func(p *boundaryProbe) { p.step.Operation.Status.Phase = model.OperationCancelled }, false, errcode.PLAN003, false},
		{"different operation", func(p *boundaryProbe) { p.step.Operation.ID = model.OperationID{15} }, false, errcode.RES001, false},
		{"unknown effect", func(p *boundaryProbe) { p.step.Current.Stage = "Unknown" }, false, errcode.REQ006, false},
		{"invalid lease", func(p *boundaryProbe) { p.err = errcode.WORK002 }, false, errcode.WORK002, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			probe := *p
			tc.change(&probe)
			tx.change = model.PhaseChange{}
			allowed, err := CheckStep(t.Context(), tx, &probe, fence)
			assertError(t, err, tc.wantErr)
			if allowed != tc.want || (tx.change.Phase == model.OperationHeld) != tc.wantHold {
				t.Fatalf("allowed = %t, transition = %+v", allowed, tx.change)
			}
		})
	}
}
