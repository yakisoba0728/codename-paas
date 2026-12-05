package gateway

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

type inventoryAuthority struct{ Authority }

func (inventoryAuthority) Check(context.Context, Peer, string) error { return nil }

type inventoryInbox func(context.Context, Scope, []byte) error

func (f inventoryInbox) Insert(ctx context.Context, scope Scope, frame []byte) error {
	return f(ctx, scope, frame)
}

type inventoryFixture struct {
	session live
	stream  stream
	key     ed25519.PrivateKey
}

func newInventoryFixture(t *testing.T) inventoryFixture {
	t.Helper()
	hello := &agentwire.Hello{AgentId: "00000000-0000-4000-8000-000000000001",
		TargetId: "00000000-0000-4000-8000-000000000002", EnrollmentGeneration: 2, TrustGeneration: 3,
		TargetKind: agentwire.ClusterTarget, Roles: []agentwire.AgentRole{agentwire.ClusterConnector}}
	cp := &agentwire.HelloResult{SessionId: "00000000-0000-4000-8000-000000000003",
		SessionChallenge: make([]byte, 32), Capabilities: []string{agentwire.KubernetesInventoryCapability}}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return inventoryFixture{
		session: live{hello: hello, peer: Peer{Identity: hello, ExpiresAt: time.Now().Add(time.Minute)}, checkpoint: cp, inventory: new(inventorySession)},
		stream: stream{transport: peerTransport{cert: &x509.Certificate{PublicKey: public, SerialNumber: big.NewInt(17)},
			stopRead: func() error { return nil }}},
		key: private,
	}
}

func (f inventoryFixture) report(at time.Time, nodes []runtime.KubernetesNode) *agentwire.Observation {
	report := agentwire.InventoryObservation(f.session.hello, at, nodes)
	report.Sequence, report.ObservedGeneration = 1, 1
	report.ReportProof = &agentwire.ReportProof{SessionId: f.session.checkpoint.SessionId,
		AgentId: f.session.hello.AgentId, KeyId: "node", ReportSequence: 1, SessionChallenge: make([]byte, 32)}
	return report
}

func TestGatewayAcceptsOnlyBoundInventory(t *testing.T) {
	const other = "00000000-0000-4000-8000-000000000009"
	cases := []struct {
		name   string
		change func(*inventoryFixture, *agentwire.Observation)
	}{
		{"valid", func(*inventoryFixture, *agentwire.Observation) {}},
		{"target", func(_ *inventoryFixture, r *agentwire.Observation) { r.KubernetesInventory.TargetId = other }},
		{"agent", func(_ *inventoryFixture, r *agentwire.Observation) { r.ReportProof.AgentId = other }},
		{"enrollment", func(_ *inventoryFixture, r *agentwire.Observation) { r.KubernetesInventory.EnrollmentGeneration-- }},
		{"trust", func(_ *inventoryFixture, r *agentwire.Observation) { r.KubernetesInventory.TrustGeneration-- }},
		{"session", func(_ *inventoryFixture, r *agentwire.Observation) { r.ReportProof.SessionId = other }},
		{"challenge", func(_ *inventoryFixture, r *agentwire.Observation) { r.ReportProof.SessionChallenge[0] = 1 }},
		{"capability", func(f *inventoryFixture, _ *agentwire.Observation) { f.session.checkpoint.Capabilities = nil }},
		{"peer role", func(f *inventoryFixture, _ *agentwire.Observation) { f.session.peer.Identity.Roles = nil }},
		{"diverged", func(f *inventoryFixture, _ *agentwire.Observation) { f.session.mode = agentwire.Diverged }},
		{"signature", func(f *inventoryFixture, _ *agentwire.Observation) {
			f.key = ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newInventoryFixture(t)
			report := f.report(time.Now(), nil)
			tc.change(&f, report)
			if err := signInventoryFixture(report, f.key); err != nil {
				t.Fatal(err)
			}
			received := 0
			g := Gateway{Authority: inventoryAuthority{}, Inbox: inventoryInbox(func(_ context.Context, scope Scope, frame []byte) error {
				serial, _, ok := agentwire.ReadInventoryInboxFrame(frame)
				if !ok || len(serial) != 1 || serial[0] != 17 || scope.Agent != f.session.hello.AgentId {
					t.Fatalf("unexpected inbox frame or scope: %v", scope)
				}
				received++
				return nil
			})}
			err := g.inventory(t.Context(), f.stream, f.session, report, time.Now())
			if tc.name == "valid" {
				if err != nil || received != 1 {
					t.Fatalf("valid inventory: err = %v, inbox entries = %d", err, received)
				}
			} else if err == nil || err.Error() != agentwire.Denied().Error() || received != 0 {
				t.Fatalf("unbound inventory: err = %v, inbox entries = %d", err, received)
			}
		})
	}
}

type inventoryReceiver struct {
	agentwire.AgentReceiver
	reports []*agentwire.Observation
}

func (r *inventoryReceiver) Receive() (agentwire.Message, error) {
	if len(r.reports) == 0 {
		return nil, io.EOF
	}
	report := r.reports[0]
	r.reports = r.reports[1:]
	return report, nil
}

func TestGatewayKeepsSessionAfterInventoryRejection(t *testing.T) {
	manyLabels := make(map[string]string, 257)
	for i := range 257 {
		manyLabels[fmt.Sprintf("feature.node.kubernetes.io/f%03d", i)] = "true"
	}
	cases := []struct {
		name       string
		offset     time.Duration
		nodes      []runtime.KubernetesNode
		want       []string
		rejections int
	}{
		{"fast clock", 11 * time.Second, nil, nil, 1},
		{"slow clock", -2*time.Minute - time.Second, nil, nil, 1},
		{"label limit", 0, []runtime.KubernetesNode{{Name: "too-many-labels", Labels: manyLabels}, {Name: "within-limit", Ready: true}}, []string{"too-many-labels", "within-limit"}, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newInventoryFixture(t)
			report := f.report(time.Now().Add(tc.offset), tc.nodes)
			next := f.report(time.Now(), []runtime.KubernetesNode{{Name: "next-report", Ready: true}})
			next.Sequence, next.ObservedGeneration, next.ReportProof.ReportSequence = 2, 2, 2
			for _, r := range []*agentwire.Observation{report, next} {
				if err := signInventoryFixture(r, f.key); err != nil {
					t.Fatal(err)
				}
			}
			f.stream.AgentReceiver = &inventoryReceiver{reports: []*agentwire.Observation{report, next}}
			inbox := new(inventoryTestInbox)
			g := Gateway{Authority: inventoryAuthority{}, Inbox: inbox}
			if err := g.relay(t.Context(), f.stream, f.session); err != nil {
				t.Fatal(err)
			}
			want := append(tc.want, "next-report")
			if !slices.Equal(inbox.nodes, want) || inbox.rejections != tc.rejections {
				t.Fatalf("inbox nodes = %v, rejected reports = %d, want %v and %d", inbox.nodes, inbox.rejections, want, tc.rejections)
			}
		})
	}
}

func TestGatewayInventoryRejectionFlood(t *testing.T) {
	for _, tc := range []struct {
		name    string
		reports int
		dropped int
	}{
		{"overflow then EOF", 3, 1},
		{"close after repeated overflow", 5000, inventoryStrikeLimit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newInventoryFixture(t)
			report := f.report(time.Now().Add(time.Hour), nil)
			if err := signInventoryFixture(report, f.key); err != nil {
				t.Fatal(err)
			}
			receiver := &inventoryReceiver{reports: slices.Repeat([]*agentwire.Observation{report}, tc.reports)}
			f.stream.AgentReceiver = receiver
			logs := captureInventoryLogs(t)
			inbox := new(inventoryTestInbox)
			g := Gateway{Authority: inventoryAuthority{}, Inbox: inbox}
			err := g.relay(t.Context(), f.stream, f.session)
			wantClose := tc.dropped == inventoryStrikeLimit
			if wantClose && (err == nil || err.Error() != agentwire.Denied().Error()) || !wantClose && err != nil {
				t.Fatalf("stream returned %v, want rate disconnect=%v", err, wantClose)
			}
			// A rate disconnect also logs which frame ended the session (R4).
			lines, ended := 3, "stage=input:Observation code=permission_denied"
			if wantClose {
				lines++
			}
			if remaining := tc.reports - 2 - tc.dropped; len(receiver.reports) < remaining-1 || inbox.rejections != 1 ||
				strings.Count(logs.String(), "\n") != lines || strings.Contains(logs.String(), ended) != wantClose ||
				!strings.Contains(logs.String(), "suppressed_reports=1") ||
				!strings.Contains(logs.String(), fmt.Sprintf("dropped_reports=%d", tc.dropped)) {
				t.Fatalf("remaining=%d rejection records=%d logs=%s", len(receiver.reports), inbox.rejections, logs)
			}
		})
	}
}

func captureInventoryLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	logs := new(bytes.Buffer)
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return logs
}

func TestGatewayAuditsSkewedInventoryAtMostHourly(t *testing.T) {
	f := newInventoryFixture(t)
	start := time.Now()
	inbox := new(inventoryTestInbox)
	g := Gateway{Authority: inventoryAuthority{}, Inbox: inbox}
	logs := captureInventoryLogs(t)
	scope := f.session.scope()
	state := new(inventorySession)
	for elapsed := time.Duration(0); elapsed < 24*time.Hour; elapsed += 15 * time.Second {
		now := start.Add(elapsed)
		if elapsed%time.Hour == 0 {
			state = new(inventorySession)
			f.session.inventory = state
		}
		if allowed, _, _ := g.inventoryLimits.admit(scope, state, now); !allowed {
			t.Fatalf("normal reporting interval rate limited at %v", elapsed)
		}
		report := f.report(now.Add(61*time.Second), nil)
		if err := signInventoryFixture(report, f.key); err != nil {
			t.Fatal(err)
		}
		if err := g.inventory(t.Context(), f.stream, f.session, report, now); err != nil {
			t.Fatal(err)
		}
	}
	g.flushInventoryAudits(t.Context(), f.session, state, start.Add(24*time.Hour), false)
	if inbox.rejections != 24 || inbox.suppressed != 23*239 ||
		strings.Count(logs.String(), "suppressed_reports=239") != 24 || strings.Count(logs.String(), "\n") != 25 {
		t.Fatalf("day of skewed inventory: %d audits, %d suppressed in the inbox, logs: %s", inbox.rejections, inbox.suppressed, logs)
	}
}

type checkingInventoryAuthority struct {
	Authority
	check func() error
}

func (a checkingInventoryAuthority) Check(context.Context, Peer, string) error { return a.check() }

func TestInventoryAuditKeepsSuppressedAfterAuthorityFailure(t *testing.T) {
	f := newInventoryFixture(t)
	inbox := new(inventoryTestInbox)
	var checkErr error
	g := Gateway{Authority: checkingInventoryAuthority{check: func() error { return checkErr }}, Inbox: inbox}
	now := time.Now()
	reject := func(at time.Time) error {
		return g.rejectInventory(t.Context(), f.session.peer, f.session.scope(), f.session.inventory, runtime.InventoryObservationTime, at)
	}
	for i := range 3 {
		if err := reject(now.Add(time.Duration(i) * time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	checkErr = agentwire.Denied()
	after := now.Add(inventoryAuditWindow)
	if err := reject(after); err == nil {
		t.Fatal("failed authority check accepted")
	}
	checkErr = nil
	if err := reject(after.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if inbox.rejections != 2 || inbox.suppressed != 3 {
		t.Fatalf("audits=%d suppressed=%d, want 2 and 3", inbox.rejections, inbox.suppressed)
	}
}

func TestInventoryAuditFlushesFallbackAndIdleEntries(t *testing.T) {
	f := newInventoryFixture(t)
	logs := captureInventoryLogs(t)
	var g Gateway
	scope, state, now := f.session.scope(), f.session.inventory, time.Now()
	reason := runtime.InventoryObservationTime
	g.inventoryLimits.audit(scope, state, reason, now)
	g.inventoryLimits.audit(scope, state, reason, now)
	g.flushInventoryAudits(t.Context(), f.session, state, now.Add(3*time.Hour), false)
	if strings.Count(logs.String(), "suppressed_reports=1") != 1 {
		t.Fatalf("idle audit summary: %s", logs)
	}

	// Fill the organization so this agent has to keep the count on its stream.
	now = now.Add(4 * time.Hour)
	for i := range inventoryTrackedAgents {
		other := scope
		other.Agent = fmt.Sprintf("other-%d", i)
		g.inventoryLimits.admit(other, new(inventorySession), now)
	}
	g.inventoryLimits.audit(scope, state, reason, now)
	g.inventoryLimits.audit(scope, state, reason, now)
	g.flushInventoryAudits(t.Context(), f.session, state, now, true)
	g.flushInventoryAudits(t.Context(), f.session, state, now, true)
	if strings.Count(logs.String(), "suppressed_reports=1") != 2 {
		t.Fatalf("fallback close audit summary: %s", logs)
	}
}

func TestInventoryRateBudgetSurvivesReconnect(t *testing.T) {
	var limits inventoryLimits
	scope := Scope{Organization: "org", Agent: "agent"}
	now := time.Now()
	for i := range 3 {
		allowed, _, _ := limits.admit(scope, new(inventorySession), now)
		if allowed != (i < 2) {
			t.Fatalf("session %d admitted=%v", i, allowed)
		}
	}
	if allowed, _, _ := limits.admit(scope, new(inventorySession), now.Add(5*time.Second)); !allowed {
		t.Fatal("agent token did not refill")
	}
}

type inventoryTestInbox struct {
	nodes      []string
	rejections int
	suppressed uint32
}

func (i *inventoryTestInbox) Insert(_ context.Context, _ Scope, frame []byte) error {
	serial, body, ok := agentwire.ReadInventoryInboxFrame(frame)
	if !ok {
		return agentwire.ErrFrame
	}
	if len(serial) == 0 {
		rejection, ok := agentwire.ReadInventoryRejectionFrame(frame)
		if !ok || rejection.Agent == (runtime.ID{}) || rejection.Reason != runtime.InventoryObservationTime {
			return agentwire.ErrFrame
		}
		i.rejections++
		i.suppressed += rejection.Suppressed
		return nil
	}
	observation := new(agentwire.Observation)
	if err := agentwire.Decode(body, observation); err != nil {
		return err
	}
	snapshot, err := agentwire.ParseInventory(observation, time.Now())
	if err != nil {
		return err
	}
	for _, node := range snapshot.Nodes {
		i.nodes = append(i.nodes, node.Name)
	}
	return nil
}

func signInventoryFixture(report *agentwire.Observation, key ed25519.PrivateKey) error {
	input, err := agentwire.InventorySigningInput(report)
	if err == nil {
		report.ReportProof.Signature = ed25519.Sign(key, input)
	}
	return err
}

func TestInventoryTrackingCapacityIsolatesOrganizations(t *testing.T) {
	logs := captureInventoryLogs(t)
	g := Gateway{Authority: inventoryAuthority{}, Inbox: new(inventoryTestInbox)}
	now := time.Now()
	for i := range inventoryTrackedAgents {
		scope := Scope{Organization: "org-a", Agent: fmt.Sprintf("agent-%d", i)}
		if allowed, _, _ := g.inventoryLimits.admit(scope, new(inventorySession), now); !allowed {
			t.Fatalf("could not fill organization A at entry %d", i)
		}
	}
	for _, org := range []string{"org-b", "org-a"} {
		t.Run(org, func(t *testing.T) { checkInventoryCapacityRelay(t, &g, org, now) })
	}
	if len(g.inventoryLimits.organizations["org-a"].agents) != inventoryTrackedAgents ||
		len(g.inventoryLimits.organizations["org-b"].agents) != 1 {
		t.Fatal("organization capacity and tracking isolation were not preserved")
	}
	scope := Scope{Organization: "org-a", Agent: "00000000-0000-4000-8000-000000000001"}
	state := new(inventorySession)
	for n := 1; n <= inventoryStrikeLimit; n++ {
		allowed, _, _ := g.inventoryLimits.admit(scope, state, now.Add(time.Duration(n)*15*time.Second))
		if !allowed || state.strikes != 0 {
			t.Fatal("tracking saturation penalized a connector at its normal reporting interval")
		}
	}
	if !strings.Contains(logs.String(), "tracking capacity reached") || strings.Contains(logs.String(), "rate exceeded") {
		t.Fatalf("unexpected capacity logs: %s", logs)
	}
}

func checkInventoryCapacityRelay(t *testing.T, g *Gateway, org string, now time.Time) {
	t.Helper()
	f := newInventoryFixture(t)
	f.session.hello.OrgId = org
	report := f.report(now, []runtime.KubernetesNode{{Name: org}})
	if err := signInventoryFixture(report, f.key); err != nil {
		t.Fatal(err)
	}
	f.stream.AgentReceiver = &inventoryReceiver{reports: []*agentwire.Observation{report}}
	if err := g.relay(t.Context(), f.stream, f.session); err != nil {
		t.Fatal(err)
	}
	nodes := g.Inbox.(*inventoryTestInbox).nodes
	if !slices.Contains(nodes, org) {
		t.Fatalf("inventory from %s did not reach the inbox", org)
	}
}

func TestInventoryRejectionAuditWindowsSeparateReasons(t *testing.T) {
	f := newInventoryFixture(t)
	var reasons []runtime.InventoryRejectionReason
	g := Gateway{Authority: inventoryAuthority{}, Inbox: inventoryInbox(func(_ context.Context, _ Scope, frame []byte) error {
		rejection, ok := agentwire.ReadInventoryRejectionFrame(frame)
		if !ok {
			return agentwire.ErrFrame
		}
		reasons = append(reasons, rejection.Reason)
		return nil
	})}
	now := time.Now()
	for i, reason := range []runtime.InventoryRejectionReason{runtime.InventoryObservationTime, runtime.InventoryInvalidObservation, runtime.InventoryObservationTime} {
		if err := g.rejectInventory(t.Context(), f.session.peer, f.session.scope(), f.session.inventory, reason, now.Add(time.Duration(i)*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	want := []runtime.InventoryRejectionReason{runtime.InventoryObservationTime, runtime.InventoryInvalidObservation}
	if !slices.Equal(reasons, want) {
		t.Fatalf("audited reasons = %v, want %v", reasons, want)
	}
}
