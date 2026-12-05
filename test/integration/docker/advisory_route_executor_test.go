//go:build integration

package docker_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	nodeexec "github.com/codename-dev/codename/internal/agent/executor"
	"github.com/codename-dev/codename/internal/agent/journal"
	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/workcodec"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// countedJournal counts the envelopes the executor hands to the node journal.
type countedJournal struct {
	nodeexec.Journal
	accepted int
}

func (j *countedJournal) Accept(ctx context.Context, w *workcodec.SignedEnvelope, keyID string) (*workcodec.Receipt, bool, error) {
	j.accepted++
	return j.Journal.Accept(ctx, w, keyID)
}

// countedRuntime counts the work the executor hands to the runtime.
type countedRuntime struct {
	runtime.RuntimeExecutor
	calls int
}

func (r *countedRuntime) Apply(ctx context.Context, v runtime.VerifiedEnvelope) (runtime.Receipt, error) {
	r.calls++
	return r.RuntimeExecutor.Apply(ctx, v)
}

// executorKindPair is the action kind cell on the product executor of the Docker edge agent. The action kind is set
// by CP code, so no CP input changes it; the signed work the edge session receives reaches Executor.Run
// (session.go:263-266), whose first check of the declared kind is the work key input of the envelope digests: an
// envelope whose declared action is not the action of its input is refused before the binder, the journal and the
// runtime (CheckEnvelopeDigests → WorkKeyInput, workcodec/signing.go:90-97, common agent core). The edge session
// (edge_session.go:260-263) and the runtime session (runtime_session.go:121) run the same executor.
//
// The executor here is the product's, with the edge session's binder (workcodec.BindEdgeRoute), a node journal
// (journal.Open) and the product's edge route runtime (EdgeRoutes) over the lab's Traefik renderer; the journal and
// the runtime are wrapped only to count calls. The attack is the next generation of the served route, signed by this
// run's key and declared as RunBuild, with the input digest and the signature recomputed (the work digest cannot be
// recomputed for a mismatched action, so it is the control's). It passes the session's checks that read the input
// action and the signature, as the test requires, and must reach neither the journal nor the runtime and leave the
// node as it was. The control is the same envelope declared as ApplyRoute: it is journaled, executed and published.
func (l *routeEdgeLab) executorKindPair(t *testing.T) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	store := must(journal.Open(l.ctx, filepath.Join(t.TempDir(), "journal.db"), l.target.AgentID.String()))
	t.Cleanup(func() { check(t, store.Close()) })
	counted := &countedJournal{Journal: store}
	runner := &countedRuntime{RuntimeExecutor: nodeexec.EdgeRoutes{Renderer: l.renderer, Target: l.target}}
	engine := nodeexec.Executor{Journal: counted, Runtime: runner,
		Bind: func(_ context.Context, w *workcodec.SignedEnvelope) (runtime.VerifiedEnvelope, error) {
			return workcodec.BindEdgeRoute(w)
		}}
	org, project, environment, operation, group := work.ID{5}, work.ID{7}, work.ID{8}, work.ID{6}, work.ID{9}
	hello := workcodec.EdgeHello(installationID, org, l.target.AgentID, l.target.TargetID, 1, 1)
	checkpoint := &workcodec.HelloResult{ProtocolVersion: 1, PolicyGeneration: 1}

	next := l.next()
	route := &agentv1.ApplyRoute{RouteId: next.Resource.ID.String(), Host: string(next.Hostname),
		Profile: workcodec.EdgeProfile, GroupId: group.String()}
	for i, endpoint := range next.Backends {
		route.Backends = append(route.Backends, &agentv1.BackendEndpoint{
			Uid: (work.ID{byte(i + 1)}).String(), PrivateAddress: endpoint.Host, Port: uint32(endpoint.Port),
		})
	}
	nonce := make([]byte, 32)
	must(rand.Read(nonce))
	issued := time.Now().UTC()
	control := &workcodec.SignedEnvelope{
		InstallationId: installationID.String(), OrgId: org.String(), ProjectId: project.String(),
		EnvironmentId: environment.String(), AgentId: l.target.AgentID.String(), TargetId: l.target.TargetID.String(),
		TargetKind: workcodec.ServerTarget, Role: workcodec.EdgeRole, OperationId: operation.String(), Step: 1,
		ResourceId: next.Resource.ID.String(), ResourceGeneration: uint64(next.Resource.Generation),
		ResourceFence: uint64(next.Resource.Fence), LeaseFence: 1, Attempt: 1, Sequence: 1, Nonce: nonce,
		ProtocolVersion: 1, EnrollmentGeneration: 1, TrustGeneration: 1, PolicyGeneration: 1, SigningFormat: 1,
		KeyId: "advisory-run", Scope: agentv1.WorkScope_WORK_SCOPE_ENVIRONMENT, Action: agentv1.Action_ACTION_APPLY_ROUTE,
		IssuedAt: timestamppb.New(issued), ExpiresAt: timestamppb.New(issued.Add(5 * time.Minute)),
		Input: &agentv1.WorkInput{Action: &agentv1.WorkInput_ApplyRoute{ApplyRoute: route}},
	}
	seal := func(envelope *workcodec.SignedEnvelope) {
		if digest, err := workcodec.InputDigest(envelope.Input); err == nil {
			envelope.InputDigest = digest[:]
		}
		if digest, err := workcodec.WorkDigest(envelope); err == nil {
			envelope.WorkDigest = digest[:]
		}
		envelope.Signature = ed25519.Sign(private, must(workcodec.SigningInput(envelope)))
	}
	seal(control)
	attack := workcodec.Clone(control)
	attack.Action = agentv1.Action_ACTION_RUN_BUILD
	seal(attack)
	// What the edge session checks before Executor.Run: the input's action against its action table, and the signature.
	for _, envelope := range []*workcodec.SignedEnvelope{control, attack} {
		if action := must(workcodec.InputAction(envelope.Input)); action != work.ActionApplyRoute {
			t.Fatalf("the envelope's input is %v, not the edge session's ApplyRoute", action)
		}
		if !ed25519.Verify(public, must(workcodec.SigningInput(envelope)), envelope.Signature) {
			t.Fatal("the envelope signed by this run's key does not verify")
		}
	}
	var published []*workcodec.Receipt
	run := func(envelope *workcodec.SignedEnvelope) error {
		return engine.Run(l.ctx, envelope, hello, checkpoint, "advisory-run",
			func(context.Context) (time.Time, error) { return time.Now().Add(time.Minute), nil },
			func(receipt *workcodec.Receipt) error {
				published = append(published, workcodec.Clone(receipt))
				return nil
			})
	}

	if err := run(attack); !errors.Is(err, workcodec.ErrWorkDenied) || counted.accepted != 0 || runner.calls != 0 || len(published) != 0 {
		t.Fatalf("attack: the executor ran an ApplyRoute input declared as RunBuild: err=%v journal=%d runtime=%d receipts=%d",
			err, counted.accepted, runner.calls, len(published))
	}
	t.Log("제품 거부: Executor.Run이 RunBuild로 선언한 ApplyRoute 입력 봉투를 작업 키 입력 검사(CheckEnvelopeDigests → WorkKeyInput)에서 거부, 저널 수락 0·런타임 호출 0·수신 0")
	l.unchanged(t)
	journaled, called := counted.accepted, runner.calls

	if err := run(control); err != nil || counted.accepted != 1 || runner.calls == 0 || len(published) == 0 ||
		published[len(published)-1].ReceiptPhase != workcodec.Completed {
		t.Fatalf("control: the executor did not run the ApplyRoute envelope: err=%v journal=%d runtime=%d receipts=%v",
			err, counted.accepted, runner.calls, published)
	}
	last := must(l.renderer.LastKnownRoute(l.ctx, next.Resource.ID))
	if last.Resource != next.Resource {
		t.Fatalf("control: the route generation %+v was not published, last known %+v", next.Resource, last)
	}
	t.Logf("대조군: 같은 봉투를 ApplyRoute로 선언하면 Executor.Run이 저널 수락 %d·런타임 호출 %d로 실행하고 세대 %d 라우트를 게시",
		counted.accepted, runner.calls, next.Resource.Generation)
	t.Logf("runtime dispatch: journal=%d adapter_calls=%d control_calls=%d", journaled, called, runner.calls)
	l.rebaseline(t, next)
}

// rebaseline records the route the control published as the lab's served route.
func (l *routeEdgeLab) rebaseline(t *testing.T, served runtime.RouteIntent) {
	t.Helper()
	l.control = served
	active := must(os.ReadFile(l.path))
	if bytes.Equal(active, l.active) {
		t.Fatal("control: the published route did not change the active file")
	}
	l.active = active
	l.routes = len(must(os.ReadDir(filepath.Dir(l.path))))
	l.staged = len(must(os.ReadDir(l.stage)))
	l.last = must(l.renderer.LastKnownRoute(l.ctx, served.Resource.ID))
	l.served = must(l.edge.request(l.ctx, served.Hostname))
	if l.served.StatusCode != http.StatusOK || l.served.Revision == "" {
		t.Fatalf("control: the published route is not served: %+v", l.served)
	}
}
