package executor

import (
	"context"
	"crypto/ed25519"
	"errors"
	"testing"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/workcodec"
)

func TestTunnelConnectorBinderRequiresAuthenticEdgeWork(t *testing.T) {
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	binder := TunnelConnectorBinder{
		Target:       work.TargetRef{Kind: work.RuntimeDocker, TargetID: work.ID{3}, AgentID: work.ID{4}},
		Installation: work.ID{1},
		Verify: func(_ context.Context, _ string, body, signature []byte) error {
			if !ed25519.Verify(public, body, signature) {
				return workcodec.ErrWorkDenied
			}
			return nil
		},
	}
	raw, err := workcodec.EncodeTunnelConnector(work.ID{5}, work.ID{6}, work.ID{}, work.ID{}, work.ID{}, work.ID{}, work.Digest{}, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	input, err := workcodec.DecodeEnvelopeInput(raw)
	if err != nil {
		t.Fatal(err)
	}
	wire := &workcodec.SignedEnvelope{
		InstallationId: binder.Installation.String(), OrgId: work.ID{2}.String(),
		TargetId: binder.Target.TargetID.String(), AgentId: binder.Target.AgentID.String(),
		OperationId: work.ID{7}.String(), ResourceId: work.ID{5}.String(),
		SigningFormat: 1, ProtocolVersion: 1, ResourceGeneration: 1, ResourceFence: 1, Step: 1,
		Scope: workcodec.OrgWorkScope, TargetKind: workcodec.ServerTarget,
		Role: workcodec.EdgeRole, Action: workcodec.RetireConnectorWork, Input: input,
	}
	bindDigest(t, wire)
	if _, err := binder.Bind(t.Context(), wire); !errors.Is(err, workcodec.ErrWorkDenied) {
		t.Fatalf("비서명 작업이 거부되지 않음: %v", err)
	}
	body, err := workcodec.SigningInput(wire)
	if err != nil {
		t.Fatal(err)
	}
	wire.Signature = ed25519.Sign(private, body)
	if _, err := binder.Bind(t.Context(), wire); err != nil {
		t.Fatalf("정상 서명 작업이 거부됨: %v", err)
	}
	input.GetRetireTunnelConnector().GroupId = work.ID{8}.String()
	bindDigest(t, wire)
	if _, err := binder.Bind(t.Context(), wire); !errors.Is(err, workcodec.ErrWorkDenied) {
		t.Fatalf("변조 작업이 거부되지 않음: %v", err)
	}
}

func bindDigest(t *testing.T, wire *workcodec.SignedEnvelope) {
	t.Helper()
	digest, err := workcodec.InputDigest(wire.Input)
	if err != nil {
		t.Fatal(err)
	}
	wire.InputDigest = append([]byte(nil), digest[:]...)
	digest, err = workcodec.WorkDigest(wire)
	if err != nil {
		t.Fatal(err)
	}
	wire.WorkDigest = append([]byte(nil), digest[:]...)
}
