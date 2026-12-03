package plans_test

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/domain/plans/deploy"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func requireError(t *testing.T, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func publicRoute(s *state) {
	s.snapshot.Desired.Routes = map[work.ID]deploy.RouteVersion{{27}: {Generation: 1, Public: true}}
}

func TestIR4C01ApplyRechecksReviewedBoundary(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(fixture)
		want   error
		phase  model.PlanPhase
	}{
		{"source", func(f fixture) { f.repo.state.snapshot.Base.Source++ }, errcode.PLAN003, model.PlanStale},
		{"image", func(f fixture) { f.repo.state.snapshot.Desired.Image[0]++ }, errcode.PLAN003, model.PlanStale},
		{"configuration", func(f fixture) { f.repo.state.snapshot.Base.Config++ }, errcode.PLAN003, model.PlanStale},
		{"secret revocation", func(f fixture) { f.repo.state.snapshot.Desired.Secrets = nil }, errcode.PLAN003, model.PlanStale},
		{"private route changes", func(f fixture) {
			f.repo.state.snapshot.Desired.Routes = map[work.ID]deploy.RouteVersion{{27}: {Generation: 2}}
		}, errcode.PLAN003, model.PlanStale},
		{"application generation", func(f fixture) { f.repo.state.snapshot.Generation++ }, errcode.PLAN003, model.PlanStale},
		{"policy generation", func(f fixture) { f.repo.state.policyGeneration++ }, errcode.PLAN003, model.PlanStale},
		{"risk increased before acceptance", func(f fixture) { publicRoute(&f.repo.state) }, errcode.PLAN003, model.PlanStale},
		{"expired", func(f fixture) { f.clock.Advance(15 * time.Minute) }, errcode.PLAN002, model.PlanExpired},
		{"revoked", func(f fixture) { f.repo.state.revoked = f.ai.Subject().ID() }, errcode.AUTH002, model.PlanReady},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.repo.state.snapshot.Desired.Secrets = map[work.ID]work.Generation{{31}: 1}
			plan := f.create(t, createRequest(f.ai, target, 1, 1))
			tc.change(f)
			_, err := f.service.Apply(t.Context(), applyRequest(f.ai, plan, 1))
			requireError(t, err, tc.want)
			if f.repo.state.plans[plan.ID].Phase != tc.phase || len(f.repo.state.operations) != 0 || len(f.repo.state.outbox) != 0 {
				t.Fatal("rejected apply changed acceptance state")
			}
		})
	}
}

func TestIR4C01ClientCannotUnderstateRisk(t *testing.T) {
	f := newFixture(t)
	publicRoute(&f.repo.state)
	for _, input := range []any{
		map[string]any{"baseGeneration": 1, "revisionRef": work.ID{7}, "risk": "safe"},
		deploy.Request{BaseGeneration: 1},
		deploy.Request{BaseGeneration: 0, OCI: &deploy.OCIInput{Digest: "sha256:" + f.repo.state.snapshot.Desired.Image.String()}},
		deploy.Request{BaseGeneration: 1, OCI: &deploy.OCIInput{Digest: "sha256:latest"}},
	} {
		request := createRequest(f.ai, target, 1, 1)
		request.Input = input
		_, err := f.service.Create(t.Context(), request)
		requireError(t, err, errcode.REQ006)
	}
	_, err := f.service.Create(t.Context(), createRequest(f.ai, target, 2, 1))
	requireError(t, err, errcode.PLAN003)
	if len(f.repo.state.plans) != 0 || len(f.repo.state.reviews) != 0 {
		t.Fatal("rejected creation persisted a plan or review")
	}
	p := f.create(t, createRequest(f.ai, target, 1, 1))
	if p.Risk != model.RiskSensitive || p.Phase != model.PlanAwaitingApproval ||
		f.repo.state.reviews[p.ID].Steps[0].Risk != model.RiskSensitive {
		t.Fatalf("public route had incomplete review: %+v", p)
	}
	_, err = f.service.Apply(t.Context(), applyRequest(f.ai, p, 1))
	requireError(t, err, errcode.APPROVAL001)
	if len(f.repo.state.operations) != 0 {
		t.Fatal("unapproved public deployment was accepted")
	}
}

func TestIR4C01SeparateSubmittersCannotSupersede(t *testing.T) {
	f := newFixture(t)
	publicRoute(&f.repo.state)
	first := f.create(t, createRequest(f.ai, target, 1, 1))
	other := f.create(t, createRequest(f.otherAI, target, 1, 2))
	replacement := f.create(t, createRequest(f.ai, target, 1, 3))
	for id, want := range map[model.PlanID]model.PlanPhase{
		first.ID: model.PlanSuperseded, other.ID: model.PlanAwaitingApproval, replacement.ID: model.PlanAwaitingApproval,
	} {
		if got := f.repo.state.plans[id].Phase; got != want {
			t.Fatalf("plan %v phase = %s, want %s", id, got, want)
		}
	}
	_, err := f.service.Apply(t.Context(), applyRequest(f.ai, other, 1))
	requireError(t, err, errcode.RES001)
	evidence := secretvalue.New([]byte{1})
	defer evidence.Destroy()
	request := applyRequest(f.ai, replacement, 2)
	request.Confirmation = &evidence
	_, err = f.service.Apply(t.Context(), request)
	requireError(t, err, nil)
	_, err = f.service.Apply(t.Context(), applyRequest(f.otherAI, other, 3))
	requireError(t, err, errcode.PLAN003)
	if f.repo.state.plans[other.ID].Phase != model.PlanStale {
		t.Fatal("competing plan did not become stale after the accepted deployment")
	}
}

func TestIR4C01ApplyRace(t *testing.T) {
	f := newFixture(t)
	p := f.create(t, createRequest(f.ai, target, 1, 1))
	raceApply(t, f, applyRequest(f.ai, p, 1), applyRequest(f.ai, p, 2), errcode.PLAN005)
}

func TestIR4C01ConfirmationRaceAcrossPlans(t *testing.T) {
	f := newFixture(t)
	publicRoute(&f.repo.state)
	first := f.create(t, createRequest(f.ai, target, 1, 1))
	second := f.create(t, createRequest(f.ai, otherTarget, 1, 2))
	evidence := secretvalue.New([]byte{1})
	defer evidence.Destroy()
	left, right := applyRequest(f.ai, first, 1), applyRequest(f.ai, second, 2)
	left.Confirmation, right.Confirmation = &evidence, &evidence
	raceApply(t, f, left, right, errcode.APPROVAL003)
}

func raceApply(t *testing.T, f fixture, left, right plans.ApplyRequest, rejection error) {
	t.Helper()
	ready, results := make(chan struct{}), make(chan error, 2)
	var wait sync.WaitGroup
	for _, request := range []plans.ApplyRequest{left, right} {
		wait.Go(func() {
			<-ready
			_, err := f.service.Apply(t.Context(), request)
			results <- err
		})
	}
	close(ready)
	wait.Wait()
	close(results)
	success := 0
	for err := range results {
		if err == nil {
			success++
		} else {
			requireError(t, err, rejection)
		}
	}
	if success != 1 || len(f.repo.state.operations) != 1 || len(f.repo.state.outbox) != 1 {
		t.Fatal("expected exactly one transaction to accept and queue the apply")
	}
}

func TestIR4C01ConfirmationRejectsExpiryAndRollsBackConsumption(t *testing.T) {
	f := newFixture(t)
	publicRoute(&f.repo.state)
	p := f.create(t, createRequest(f.ai, target, 1, 1))
	evidence := secretvalue.New([]byte{1})
	defer evidence.Destroy()
	request := applyRequest(f.ai, p, 1)
	request.Confirmation = &evidence

	request.IfMatch = plans.ETag(work.Digest{28})
	_, err := f.service.Apply(t.Context(), request)
	requireError(t, err, errcode.PLAN001)
	request.IfMatch = plans.ETag(p.Digest)
	f.clock.Advance(time.Minute)
	_, err = f.service.Apply(t.Context(), request)
	requireError(t, err, errcode.APPROVAL002)
	f.repo.state.confirmationExpiry = f.clock.Now().Add(time.Minute)
	f.repo.state.denyAccept = true
	_, err = f.service.Apply(t.Context(), request)
	requireError(t, err, errcode.PLATFORM001)
	if f.repo.state.confirmed || len(f.repo.state.operations) != 0 || f.repo.state.plans[p.ID].Phase != model.PlanAwaitingApproval {
		t.Fatal("failed transaction retained evidence or acceptance")
	}
	f.repo.state.denyAccept = false
	first, err := f.service.Apply(t.Context(), request)
	requireError(t, err, nil)
	f.clock.Advance(time.Minute)
	replay, err := f.service.Apply(t.Context(), request)
	requireError(t, err, nil)
	if !f.repo.state.confirmed || !replay.Replayed || replay.Operation.ID != first.Operation.ID || len(f.repo.state.outbox) != 1 {
		t.Fatal("idempotent replay did not preserve the accepted operation")
	}
}

func TestIR4C01IrreversibleAIRequiresHumanApproval(t *testing.T) {
	f := newFixture(t)
	f.repo.state.snapshot.Steps[0].Irreversible = true
	p := f.create(t, createRequest(f.ai, target, 1, 1))
	approval := f.repo.state.approvals[p.ID]
	item := plans.ApprovalItem{PlanID: p.ID, Digest: p.Digest, ID: approval.ID}
	apply := applyRequest(f.ai, p, 1)
	apply.ApprovalID = approval.ID
	_, err := f.service.Apply(t.Context(), apply)
	requireError(t, err, errcode.APPROVAL001)

	evidence := secretvalue.New([]byte{1})
	defer evidence.Destroy()
	confirmation := apply
	confirmation.ApprovalID, confirmation.Confirmation = work.ID{}, &evidence
	_, err = f.service.Apply(t.Context(), confirmation)
	requireError(t, err, errcode.APPROVAL002)

	decision := plans.ApprovalRequest{
		Scope: f.ai, RequestID: fixtureRequest, Items: []plans.ApprovalItem{item},
		Session: ports.HumanSession{Subject: f.ai.Subject().ID()},
	}
	requireError(t, f.service.DecideApproval(t.Context(), decision), errcode.AUTH002)
	decision.Scope, decision.Session.Subject = f.human, f.human.Subject().ID()
	requireError(t, f.service.DecideApproval(t.Context(), decision), errcode.AUTH003)
	if len(f.repo.state.operations) != 0 {
		t.Fatal("irreversible AI plan was accepted without fresh human MFA")
	}
	intent, err := plans.ApprovalIntent(scopeRef, decision.Items, false)
	requireError(t, err, nil)
	f.repo.state.proofs[intent] = true
	requireError(t, f.service.DecideApproval(t.Context(), decision), nil)
	_, err = f.service.Apply(t.Context(), apply)
	requireError(t, err, nil)
	if !f.repo.state.approvals[p.ID].Consumed || f.repo.state.proofs[intent] || len(f.repo.state.outbox) != 1 {
		t.Fatal("acceptance failed to consume approval and bind the operation")
	}
}

func TestIR4C01UnbuiltGitDeployRequiresBuildStep(t *testing.T) {
	f := newFixture(t)
	f.repo.state.snapshot.Desired.Image = work.Digest{}
	request := createRequest(f.ai, target, 1, 1)
	request.Input = deploy.Request{
		BaseGeneration: 1, Git: &deploy.GitInput{SourceSHA: "1234567890abcdef1234567890abcdef12345678"},
	}
	_, err := f.service.Create(t.Context(), request)
	requireError(t, err, errcode.REQ006)
	f.repo.state.snapshot.Steps = append([]deploy.Step{
		{Stage: deploy.Build, EffectDigest: work.Digest{31}},
	}, f.repo.state.snapshot.Steps...)
	plan := f.create(t, request)
	review := f.repo.state.reviews[plan.ID]
	if review.Desired.Source == 0 || review.Steps[0].Stage != deploy.Build {
		t.Fatal("unbuilt deployment was not bound to its source generation and build")
	}
}
