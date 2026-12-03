package gateway

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"fmt"
	"io"
	"math/big"
	"slices"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

type inventoryAuthority struct{ Authority }

func (inventoryAuthority) Check(context.Context, Peer) error { return nil }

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
		session: live{hello: hello, peer: Peer{Identity: hello, ExpiresAt: time.Now().Add(time.Minute)}, checkpoint: cp},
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
			err := g.inventory(t.Context(), f.stream, f.session, report)
			if tc.name == "valid" {
				if err != nil || received != 1 {
					t.Fatalf("valid inventory: err = %v, inbox entries = %d", err, received)
				}
			} else if connect.CodeOf(err) != connect.CodePermissionDenied || received != 0 {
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
		{"label limit", 0, []runtime.KubernetesNode{{Name: "too-many-labels", Labels: manyLabels}, {Name: "within-limit", Ready: true}}, []string{"within-limit"}, 0},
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

type inventoryTestInbox struct {
	nodes      []string
	rejections int
}

func (i *inventoryTestInbox) Insert(_ context.Context, _ Scope, frame []byte) error {
	serial, body, ok := agentwire.ReadInventoryInboxFrame(frame)
	if !ok {
		return agentwire.ErrFrame
	}
	if len(serial) == 0 {
		i.rejections++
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
