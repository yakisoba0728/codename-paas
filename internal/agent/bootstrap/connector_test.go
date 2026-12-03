package bootstrap

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/agent/secretfiles"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/workcodec"
)

type connectorAdmission struct {
	key                                      ed25519.PrivateKey
	installation, org, target, agent, tunnel work.ID
	group, remote                            work.ID
}

func newConnectorAdmission(t *testing.T) connectorAdmission {
	t.Helper()
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return connectorAdmission{key: key, installation: work.ID{1}, org: work.ID{2}, target: work.ID{3}, agent: work.ID{4},
		tunnel: work.ID{9}, group: work.ID{10}, remote: work.ID{11}}
}

func (f connectorAdmission) connector(group work.ID) edgeConnector {
	return edgeConnector{target: work.TargetRef{Kind: work.RuntimeDocker, AgentID: f.agent, TargetID: f.target},
		installation: f.installation, group: group,
		apply: func(context.Context, runtime.VerifiedEnvelope, workcodec.TunnelConnectorAction, secretvalue.Value) ([]runtime.TunnelConnectorObservation, error) {
			return nil, errors.New("connector applied")
		}}
}

func (f connectorAdmission) verify(_ context.Context, _ string, body, signature []byte) error {
	if !ed25519.Verify(f.key.Public().(ed25519.PublicKey), body, signature) {
		return workcodec.ErrWorkDenied
	}
	return nil
}

// signed is the delivery a signer issues for the fixture's tunnel: an
// operation step, or a redelivery when session is set.
func (f connectorAdmission) signed(t *testing.T, session work.ID, retire bool) *workcodec.SignedEnvelope {
	t.Helper()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	attempt := workcodec.WorkAttempt{OperationID: work.ID{5}, AgentID: f.agent, TargetID: f.target, Step: 2,
		TrustGeneration: 1, EnrollmentGeneration: 1, ResourceGeneration: 1, ResourceFence: 10}
	if session != (work.ID{}) {
		attempt.OperationID, attempt.Step, attempt.ResourceFence = f.tunnel, 4, 12
	}
	raw, err := workcodec.EncodeTunnelConnector(f.tunnel, f.group, f.remote, work.ID{7}, work.ID{8}, session, work.Digest{1}, []byte("sealed"), retire)
	check(err)
	input, err := workcodec.DecodeSignerInput(raw)
	check(err)
	envelope, err := workcodec.PrepareSignerEnvelope(workcodec.SignerEnvelope{
		WorkAuthorization: workcodec.WorkAuthorization{WorkAttempt: attempt, InputDigest: input.Digest, PolicyGeneration: 1},
		InstallationID:    f.installation, OrganizationID: f.org, ResourceID: f.tunnel,
		Role: work.RoleEdge, Scope: work.ScopeOrganization, Input: input,
	})
	check(err)
	now := time.Now()
	envelope.Attempt, envelope.Sequence, envelope.LeaseFence = 1, 1, 1
	envelope.IssuedAt, envelope.ExpiresAt, envelope.KeyID = now, now.Add(45*time.Second), "fixture"
	nonce := [32]byte{1}
	body, err := envelope.SigningInput(nonce)
	check(err)
	encoded, err := envelope.EncodeSigned(nonce, ed25519.Sign(f.key, body))
	check(err)
	wire := new(workcodec.SignedEnvelope)
	check(workcodec.Decode(encoded, wire))
	return wire
}

func TestEdgeConnectorBindsOnlyItsGroup(t *testing.T) {
	f := newConnectorAdmission(t)
	for name, wire := range map[string]*workcodec.SignedEnvelope{
		"ensure": f.signed(t, work.ID{}, false), "retire": f.signed(t, work.ID{}, true), "redelivery": f.signed(t, work.ID{14}, false),
	} {
		t.Run(name, func(t *testing.T) {
			verified, err := f.connector(f.group).bind(t.Context(), wire, f.verify)
			if err != nil || verified.Action().(workcodec.TunnelConnectorAction).Group != f.group {
				t.Fatalf("자기 그룹의 서명된 커넥터 작업이 거부됨: %v", err)
			}
			if _, err := f.connector(work.ID{12}).bind(t.Context(), wire, f.verify); !errors.Is(err, workcodec.ErrWorkDenied) {
				t.Fatalf("다른 그룹의 커넥터 작업이 거부되지 않음: %v", err)
			}
		})
	}
}

type connectorFence struct{ err error }

func (f connectorFence) CheckConnectorFence(context.Context, *workcodec.SignedEnvelope) error {
	return f.err
}

func TestEdgeConnectorReconnectAdmitsOnlyFencedRedelivery(t *testing.T) {
	f := newConnectorAdmission(t)
	fenced := errors.New("fenced")
	for name, test := range map[string]struct {
		wire  *workcodec.SignedEnvelope
		group work.ID
		fence error
		want  error
	}{
		"another group":         {wire: f.signed(t, work.ID{14}, false), group: work.ID{12}, want: workcodec.ErrWorkDenied},
		"stale local fence":     {wire: f.signed(t, work.ID{14}, false), group: f.group, fence: fenced, want: fenced},
		"operation delivery":    {wire: f.signed(t, work.ID{}, false), group: f.group, want: workcodec.ErrWorkDenied},
		"retirement":            {wire: f.signed(t, work.ID{}, true), group: f.group, want: workcodec.ErrWorkDenied},
		"token for another key": {wire: f.signed(t, work.ID{14}, false), group: f.group, want: secretfiles.ErrDelivery},
	} {
		t.Run(name, func(t *testing.T) {
			err := f.connector(test.group).reconnect(connectorFence{test.fence}, f.verify)(t.Context(), test.wire)
			if !errors.Is(err, test.want) {
				t.Fatalf("재전달 결과: %v", err)
			}
		})
	}
}

func TestTunnelTokenNamesApprovedTunnel(t *testing.T) {
	remote := work.ID{11}
	token := func(raw string) secretvalue.Value {
		return secretvalue.New(base64.StdEncoding.AppendEncode(nil, []byte(raw)))
	}
	if err := checkTunnelToken(token(`{"a":"account","t":"`+remote.String()+`","s":"c2VjcmV0"}`), remote); err != nil {
		t.Fatalf("승인된 터널의 토큰이 거부됨: %v", err)
	}
	for name, value := range map[string]secretvalue.Value{
		"another tunnel": token(`{"t":"` + work.ID{12}.String() + `"}`),
		"no tunnel":      token(`{"a":"account"}`),
		"not a claim":    token(remote.String()),
		"not encoded":    secretvalue.New([]byte(`{"t":"` + remote.String() + `"}`)),
	} {
		if err := checkTunnelToken(value, remote); !errors.Is(err, errcode.SECRET001) {
			t.Fatalf("%s: 승인된 터널의 것이 아닌 토큰이 거부되지 않음: %v", name, err)
		}
	}
}
