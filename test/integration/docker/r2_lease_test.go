//go:build integration

package docker_test

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/agent/journal"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/moby/moby/client"
)

func TestR2LeaseFencesDelayedAgent(t *testing.T) {
	if os.Getenv("CODENAME_TEST_R2_PRODUCT") != "1" {
		t.Skip("CODENAME_TEST_R2_PRODUCT=1")
	}
	root := buildR2(t)
	ctx, labs := testkit.DinDWithOptions(t, testkit.DinDOptions{Prefix: "cn-r2i-", UnixSocket: true})
	var nodes [3]node
	for i, lab := range labs {
		nodes[i] = newNode(t, ctx, lab, byte(i))
	}
	image := loadFixture(t, ctx, nodes, labs[0].ImageID)
	f := r2Setup(t, ctx, root, image)
	f.replaceCertificate(-time.Hour, 23*time.Hour)
	run := &delayedAgent{key: ed25519.NewKeyFromSeed(f.signSeed[:]), image: image, acknowledged: make(chan error, 1)}
	server := f.delayedGateway(run)
	defer server.Close()
	f.gateway = strings.TrimPrefix(server.URL, "https://")
	stop := f.startAgent(strings.TrimPrefix(nodes[0].engine.DaemonHost(), "unix://"))
	defer stop()
	select {
	case err := <-run.acknowledged:
		check(t, err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	j := must(journal.Open(ctx, filepath.Join(f.root, "journal.db"), r2Agent))
	defer func() { check(t, j.Close()) }()
	f.wait("runtime fence writes a rejected receipt", func() bool {
		head := must(j.Snapshot(ctx))
		return head.Counter >= 2
	})
	receipt := must(j.Receipt(ctx, 2))
	if receipt.ReceiptPhase != agentwire.Rejected {
		t.Fatalf("receipt after lease expiration: %v", receipt.ReceiptPhase)
	}
	effects := must(nodes[0].engine.ContainerList(ctx, client.ContainerListOptions{All: true}))
	if len(effects.Items) != 0 {
		t.Fatalf("expired lease reached Docker: %d container effects", len(effects.Items))
	}
	t.Log("QA16-004 실제 에이전트가 ACK 대기 중 5초 리스를 넘긴 뒤 SQLite에 거부 기록, DinD 효과 0건")
}

type delayedAgent struct {
	key          ed25519.PrivateKey
	image        work.Digest
	acknowledged chan error
}

func (f *r2Fixture) delayedGateway(run *delayedAgent) *httptest.Server {
	f.t.Helper()
	root := must(x509.ParseCertificate(f.certificate().Certificate[1]))
	pool := x509.NewCertPool()
	pool.AddCert(root)
	_, handler := agentwire.AgentHandler(func(ctx context.Context, wire agentwire.AgentReceiver) error {
		err := run.session(ctx, wire)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case run.acknowledged <- err:
		}
		if err == nil {
			<-ctx.Done()
		}
		return err
	})
	server := httptest.NewUnstartedServer(handler)
	server.TLS = agentwire.ServerTLS(must(tls.LoadX509KeyPair(filepath.Join(f.root, "gateway.pem"), filepath.Join(f.root, "gateway.key"))), pool)
	server.EnableHTTP2 = true
	server.StartTLS()
	return server
}

func (s delayedAgent) session(ctx context.Context, wire agentwire.AgentReceiver) error {
	hello, err := receiveAgent[*agentwire.Hello](wire)
	if err != nil {
		return err
	}
	cp := &agentwire.HelloResult{
		AgentId: r2Agent, SessionId: r2Session, ProtocolVersion: 1, ObservationMode: agentwire.Normal,
		Capabilities: agentwire.DockerCompatibility().Capabilities, TrustGeneration: 1, EnrollmentGeneration: 2,
		PolicyGeneration: 1, ServerTime: agentwire.Timestamp(time.Now()), HeartbeatIntervalSeconds: 15,
		ExpectedJournalDigest: make([]byte, 32), SessionChallenge: make([]byte, 32),
		CheckpointProof: &agentwire.CheckpointProof{ClientNonce: hello.ClientNonce,
			KeyId: "work-test", ExpiresAt: agentwire.Timestamp(time.Now().Add(25 * time.Second))},
	}
	if err := s.send(wire, cp, &cp.CheckpointProof.Signature); err != nil {
		return err
	}
	if _, err := receiveAgent[*agentwire.JournalProof](wire); err != nil {
		return err
	}
	return s.delayAcceptedAck(ctx, wire, cp)
}

func (s delayedAgent) delayAcceptedAck(ctx context.Context, wire agentwire.AgentReceiver, cp *agentwire.HelloResult) error {
	heartbeat, err := receiveAgent[*agentwire.Heartbeat](wire)
	if err != nil {
		return err
	}
	now := time.Now()
	deadline := now.Add(5 * time.Second)
	lease := &agentwire.SessionLease{
		AgentId: cp.AgentId, SessionId: cp.SessionId, TrustGeneration: 1, EnrollmentGeneration: 2, PolicyGeneration: 1,
		Sequence: heartbeat.Sequence, KeyId: "work-test", IssuedAt: agentwire.Timestamp(now), ExpiresAt: agentwire.Timestamp(deadline),
	}
	if err := s.send(wire, lease, &lease.Signature); err != nil {
		return err
	}
	if err := s.sendWork(wire, now); err != nil {
		return err
	}
	accepted, err := receiveAgent[*agentwire.Receipt](wire)
	if err != nil {
		return err
	}
	if accepted.ReceiptPhase != agentwire.Accepted {
		return errors.New("expected Accepted before delaying the ACK")
	}
	timer := time.NewTimer(time.Until(deadline.Add(200 * time.Millisecond)))
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
	}
	ack := &agentwire.ReceiptAck{
		AgentId: cp.AgentId, SessionId: cp.SessionId, SessionChallenge: cp.SessionChallenge,
		TrustGeneration: 1, EnrollmentGeneration: 2, KeyId: "work-test",
		CommittedReportSequence: accepted.ReportProof.ReportSequence, OperationId: accepted.OperationId,
		Step: accepted.Step, Sequence: accepted.Sequence, WorkDigest: accepted.WorkDigest, ReceiptPhase: accepted.ReceiptPhase,
	}
	return s.send(wire, ack, &ack.Signature)
}

func (s delayedAgent) sendWork(wire agentwire.AgentReceiver, now time.Time) error {
	input, _, err := agentwire.PrepareDockerRevision(agentwire.DockerRevisionInput{
		Application: r2ID(r2App), Service: work.ID{1}, Revision: work.ID{2}, Placement: work.ID{3},
		Slot: 1, Repository: fixtureRepo, ImageDigest: s.image, Port: 80,
	})
	if err != nil {
		return err
	}
	envelope, err := agentwire.PrepareSignerEnvelope(agentwire.SignerEnvelope{
		WorkAuthorization: agentwire.WorkAuthorization{
			WorkAttempt: agentwire.WorkAttempt{
				OperationID: r2ID(r2Operation), AgentID: r2ID(r2Agent), TargetID: r2ID(r2Target),
				Sequence: 1, Attempt: 1, TrustGeneration: 1, EnrollmentGeneration: 2, ResourceGeneration: 1,
				LeaseFence: 1, ResourceFence: 1,
			}, InputDigest: input.Digest, PolicyGeneration: 1, KeyID: "work-test", ExpiresAt: now.Add(40 * time.Second),
		},
		InstallationID: r2ID(r2Installation), OrganizationID: r2ID(r2Org), ProjectID: work.ID{4}, EnvironmentID: work.ID{5},
		ResourceID: r2ID(r2App), Role: work.RoleWorkload, Scope: work.ScopeEnvironment, IssuedAt: now, Input: input,
	})
	if err != nil {
		return err
	}
	nonce := [32]byte{1}
	preimage, err := envelope.SigningInput(nonce)
	if err != nil {
		return err
	}
	raw, err := envelope.EncodeSigned(nonce, ed25519.Sign(s.key, preimage))
	if err != nil {
		return err
	}
	message := new(agentwire.SignedEnvelope)
	if err := agentwire.Decode(raw, message); err != nil {
		return err
	}
	return wire.Send(message)
}

func (s delayedAgent) send(wire agentwire.AgentReceiver, frame agentwire.Message, signature *[]byte) error {
	body, err := agentwire.SigningInput(frame)
	if err != nil {
		return err
	}
	*signature = ed25519.Sign(s.key, body)
	return wire.Send(frame)
}

func receiveAgent[T agentwire.Message](wire agentwire.AgentReceiver) (T, error) {
	var zero T
	message, err := wire.Receive()
	if err != nil {
		return zero, err
	}
	frame, ok := message.(T)
	if !ok {
		return zero, fmt.Errorf("expected %T, received %T: %w", zero, message, agentwire.ErrFrame)
	}
	return frame, nil
}
