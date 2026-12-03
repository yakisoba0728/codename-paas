//go:build linux && integration

package bootstrap

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/codename-dev/codename/internal/adapters/docker"
	"github.com/codename-dev/codename/internal/agent/journal"
	"github.com/codename-dev/codename/internal/agent/secretfiles"
	"github.com/codename-dev/codename/internal/cp/gateway"
	"github.com/codename-dev/codename/internal/cp/signer"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/workcodec"
	"github.com/moby/moby/client"
)

func TestDinDSignedTunnelConnector(t *testing.T) {
	if os.Getenv("CODENAME_TEST_DIND") != "1" {
		t.Skip("CODENAME_TEST_DIND=1")
	}
	directory, err := os.MkdirTemp("/dev/shm", "cn-signed-connector-")
	checkConnectorFixture(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	ctx, socket, engine := testkit.RootlessDinD(t, directory)
	const network = "connector-edge"
	_, err = engine.NetworkCreate(ctx, network, client.NetworkCreateOptions{Driver: "bridge"})
	checkConnectorFixture(t, err)
	pull, err := engine.ImagePull(ctx, work.TunnelConnectorImage, client.ImagePullOptions{})
	checkConnectorFixture(t, err)
	_, err = io.Copy(io.Discard, pull)
	checkConnectorFixture(t, errors.Join(err, pull.Close()))
	tokens := filepath.Join(directory, "tokens")
	config := docker.CloudflaredConfig{Socket: socket, Network: network, TokenDirectory: tokens}
	f := newConnectorFixture(t)
	wire := f.relay(t, ctx, f.signed(t, work.ID{}))
	f.checkRejected(t, ctx, config, wire)
	if found, err := engine.ContainerList(ctx, client.ContainerListOptions{All: true}); err != nil || len(found.Items) != 0 {
		t.Fatalf("승인 작업 전 컨테이너가 생성됨: %v", err)
	}
	agent := f.agent(config)
	verified, err := agent.bind(ctx, wire, f.verify)
	checkConnectorFixture(t, err)
	_, err = agent.execute(ctx, verified, verified.Action().(workcodec.TunnelConnectorAction))
	checkConnectorFixture(t, err)
	name := "cn-cloudflared-" + f.binding.Version.String()
	first := inspectTestConnector(t, ctx, engine, name)
	_, err = engine.ContainerStop(ctx, first.Container.ID, client.ContainerStopOptions{})
	checkConnectorFixture(t, err)
	checkConnectorFixture(t, os.RemoveAll(tokens))
	session := work.ID{14}
	restore := f.relay(t, ctx, f.signed(t, session))
	agent = f.agent(config)
	local, err := journal.Open(ctx, filepath.Join(t.TempDir(), "journal.db"), f.binding.Agent.String())
	checkConnectorFixture(t, err)
	t.Cleanup(func() { checkConnectorFixture(t, local.Close()) })
	checkConnectorFixture(t, agent.reconnect(local, f.verify)(ctx, restore))
	second := inspectTestConnector(t, ctx, engine, name)
	if first.Container.ID != second.Container.ID || first.Container.State.StartedAt == second.Container.State.StartedAt {
		t.Fatal("토큰 재전달 후 기존 커넥터가 재시작되지 않음")
	}
}

func inspectTestConnector(t *testing.T, ctx context.Context, engine *client.Client, name string) client.ContainerInspectResult {
	t.Helper()
	result, err := engine.ContainerInspect(ctx, name, client.ContainerInspectOptions{})
	checkConnectorFixture(t, err)
	c := result.Container
	if c.State == nil || c.State.StartedAt == "" || c.HostConfig.LogConfig.Type != "none" ||
		!slices.Contains(c.Config.Cmd, "--token-file") || len(c.HostConfig.Mounts) != 1 || !c.HostConfig.Mounts[0].ReadOnly {
		t.Fatal("커넥터 시작 또는 토큰 파일 격리 설정을 확인할 수 없음")
	}
	return result
}

type connectorFixtureKey struct{ ed25519.PrivateKey }

func (k connectorFixtureKey) PublicKey() [32]byte { return [32]byte(k.Public().(ed25519.PublicKey)) }
func (k connectorFixtureKey) Sign(body []byte) ([]byte, error) {
	return ed25519.Sign(k.PrivateKey, body), nil
}

type connectorFixture struct {
	key       connectorFixtureKey
	delivery  secretfiles.ConnectorKey
	recipient age.Recipient
	binding   ports.TunnelConnectorBinding
	// tokenTunnel is the remote tunnel the sealed token itself names.
	tokenTunnel work.ID
}

// The approved delivery names one remote tunnel; a sealed token minted for
// another must never reach the connector runtime.
func TestSignedConnectorRefusesTokenOfAnotherTunnel(t *testing.T) {
	f := newConnectorFixture(t)
	var applied int
	run := func() error {
		agent := f.agent(docker.CloudflaredConfig{})
		agent.apply = func(context.Context, runtime.VerifiedEnvelope, workcodec.TunnelConnectorAction, secretvalue.Value) ([]runtime.TunnelConnectorObservation, error) {
			applied++
			return nil, nil
		}
		verified, err := agent.bind(t.Context(), f.relay(t, t.Context(), f.signed(t, work.ID{})), f.verify)
		checkConnectorFixture(t, err)
		_, err = agent.execute(t.Context(), verified, verified.Action().(workcodec.TunnelConnectorAction))
		return err
	}
	if err := run(); err != nil || applied != 1 {
		t.Fatalf("승인된 터널의 토큰이 커넥터에 전달되지 않음: %v", err)
	}
	f.tokenTunnel = work.ID{13}
	if err := run(); !errors.Is(err, errcode.SECRET001) || applied != 1 {
		t.Fatalf("다른 터널의 토큰이 커넥터에 전달됨: %v", err)
	}
}

func newConnectorFixture(t *testing.T) connectorFixture {
	t.Helper()
	_, signing, err := ed25519.GenerateKey(nil)
	checkConnectorFixture(t, err)
	raw := []byte("AGE-SECRET-KEY-1QQQSYQCYQ5RQWZQFPG9SCRGWPUGPZYSNZS23V9CCRYDPK8QARC0SWRYDWG")
	defer clear(raw)
	node, err := age.ParseX25519Identity(string(raw))
	checkConnectorFixture(t, err)
	public, err := hex.DecodeString("8f40c5adb68f25624ae5b214ea767a6ec94d829d3d7b5e1ad1ba6f3e2138285f")
	checkConnectorFixture(t, err)
	delivery, err := secretfiles.ParseConnectorKey([32]byte(public), raw)
	checkConnectorFixture(t, err)
	return connectorFixture{key: connectorFixtureKey{signing}, delivery: delivery, recipient: node.Recipient(),
		binding: ports.TunnelConnectorBinding{
			Installation: work.ID{1}, Organization: work.ID{2}, Target: work.ID{3}, Agent: work.ID{4},
			Operation: work.ID{5}, Secret: work.ID{7}, Version: work.ID{8}, Tunnel: work.ID{9}, Group: work.ID{10},
			Remote: work.ID{11}, DeliveryKey: sha256.Sum256(public), Generation: 1, Trust: 1, Policy: 1, Enrollment: 1, Step: 2, Fence: 10,
		}, tokenTunnel: work.ID{11}}
}

func (f connectorFixture) signed(t *testing.T, session work.ID) ports.SignedEnvelope {
	t.Helper()
	b := f.binding
	if session != (work.ID{}) {
		b.Session, b.Operation, b.Step, b.Fence = session, b.Tunnel, 4, 12
	}
	key := work.WorkKey{InstallationID: b.Installation, OrganizationID: b.Organization,
		OperationID: b.Operation, TargetID: b.Target, Step: b.Step}
	header, err := workcodec.TunnelTokenBinding(key, b.Agent, b.Secret, b.Version, b.Enrollment, b.DeliveryKey)
	checkConnectorFixture(t, err)
	raw, err := workcodec.EncodeTunnelConnector(b.Tunnel, b.Group, b.Remote, b.Secret, b.Version,
		b.Session, b.DeliveryKey, sealTestConnector(t, f.recipient, header, f.tokenTunnel), false)
	checkConnectorFixture(t, err)
	approved, err := signer.PrepareTunnelConnector(b, raw)
	checkConnectorFixture(t, err)
	now := time.Now()
	signed, _, err := approved.Sign(ports.LeaseFence{Token: 1, Attempt: 1, WorkDigest: approved.Digest()},
		now, now.Add(45*time.Second), "fixture", [32]byte{1}, nil, f.key)
	checkConnectorFixture(t, err)
	return signed
}

type connectorFixtureRelay struct{ gateway.Relay }

func (connectorFixtureRelay) Work(context.Context, gateway.Scope) <-chan *agentwire.SignedEnvelope {
	return nil
}

func (f connectorFixture) relay(t *testing.T, ctx context.Context, signed ports.SignedEnvelope) *workcodec.SignedEnvelope {
	t.Helper()
	stream, cancel := context.WithCancel(ctx)
	defer cancel()
	relay := &gateway.EdgeRelay{Relay: connectorFixtureRelay{}}
	b := f.binding
	output := relay.Work(stream, gateway.Scope{Installation: b.Installation.String(), Organization: b.Organization.String(),
		Agent: b.Agent.String(), TrustGeneration: uint64(b.Trust), EnrollmentGeneration: uint64(b.Enrollment)})
	checkConnectorFixture(t, relay.Publish(stream, signed))
	select {
	case wire := <-output:
		return wire
	case <-stream.Done():
		t.Fatal("gateway가 커넥터 작업을 전달하지 않음")
		return nil
	}
}

func (f connectorFixture) agent(config docker.CloudflaredConfig) edgeConnector {
	b := f.binding
	return edgeConnector{target: work.TargetRef{Kind: work.RuntimeDocker, AgentID: b.Agent, TargetID: b.Target},
		installation: b.Installation, group: b.Group, key: f.delivery,
		apply: func(ctx context.Context, verified runtime.VerifiedEnvelope, action workcodec.TunnelConnectorAction, token secretvalue.Value) ([]runtime.TunnelConnectorObservation, error) {
			return applyEdgeConnector(ctx, config, b.Target, verified, action, token, func(context.Context, netip.AddrPort) (string, error) {
				return work.ID{12}.String(), nil
			}, testConnectorTokenStage)
		}}
}

func (f connectorFixture) verify(_ context.Context, _ string, body, signature []byte) error {
	public := f.key.PublicKey()
	if !ed25519.Verify(public[:], body, signature) {
		return workcodec.ErrWorkDenied
	}
	return nil
}

func sealTestConnector(t *testing.T, recipient age.Recipient, header []byte, remote work.ID) []byte {
	t.Helper()
	var sealed bytes.Buffer
	writer, err := age.Encrypt(&sealed, recipient)
	checkConnectorFixture(t, err)
	_, err = writer.Write(append(binary.AppendUvarint(nil, uint64(len(header))), header...))
	checkConnectorFixture(t, err)
	raw := []byte(`{"a":"00000000000000000000000000000000","t":"` + remote.String() + `","s":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}`)
	_, err = writer.Write(base64.StdEncoding.AppendEncode(nil, raw))
	checkConnectorFixture(t, errors.Join(err, writer.Close()))
	return sealed.Bytes()
}

func (f connectorFixture) checkRejected(t *testing.T, ctx context.Context, config docker.CloudflaredConfig, wire *workcodec.SignedEnvelope) {
	t.Helper()
	unsigned, tampered := workcodec.Clone(wire), workcodec.Clone(wire)
	unsigned.Signature = nil
	tampered.Input.GetEnsureTunnelConnector().SealedValue[0] ^= 1
	digest, err := workcodec.InputDigest(tampered.Input)
	checkConnectorFixture(t, err)
	tampered.InputDigest = digest[:]
	for _, invalid := range []*workcodec.SignedEnvelope{unsigned, tampered} {
		if _, err := f.agent(config).bind(ctx, invalid, f.verify); !errors.Is(err, workcodec.ErrWorkDenied) {
			t.Fatalf("잘못된 커넥터 작업이 거부되지 않음: %v", err)
		}
	}
}

func checkConnectorFixture(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func testConnectorTokenStage(_ context.Context, directory string, tunnel, version work.ID, token secretvalue.Value) error {
	return token.Reveal(func(raw []byte) error {
		return connectorTokenInput([]string{directory, tunnel.String(), version.String()}, bytes.NewReader(raw))
	})
}
