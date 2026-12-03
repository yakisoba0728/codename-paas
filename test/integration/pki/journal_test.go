package pki_test

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/cp/signer"
	"github.com/codename-dev/codename/internal/domain/trust"
	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/codename-dev/codename/internal/workcodec"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type journalStore struct {
	a        signer.JournalAuthority
	held     work.Digest
	advances int
}

func (s *journalStore) InJournal(ctx context.Context, _ ports.AgentCheckpointRef, run func(context.Context, signer.JournalTx) error) error {
	tx := *s
	if err := run(ctx, &tx); err != nil {
		return err
	}
	*s = tx
	return nil
}

func (s *journalStore) JournalAuthority(context.Context) (signer.JournalAuthority, error) {
	return s.a, nil
}

func (s *journalStore) AdvanceJournal(_ context.Context, next ports.JournalCheckpoint) error {
	s.a.Head = next
	s.advances++
	return nil
}

func (s *journalStore) HoldInstallation(_ context.Context, proof work.Digest) error {
	s.a.Installation.Held = true
	s.held = proof
	return nil
}

type journalFixture struct {
	service *signer.Journal
	store   *journalStore
	nodeKey ed25519.PrivateKey
	cpKey   signer.SigningKey
	ref     ports.AgentCheckpointRef
	proof   *agentv1.JournalProof
}

func newJournalFixture(t *testing.T) *journalFixture {
	t.Helper()
	f := newWorkFixture(t)
	node := f.store.auth.Bindings[0].Node
	instance, sessionID := identifier(39), identifier(40)
	proof := &agentv1.JournalProof{
		JournalInstance: instance.String(), JournalDigest: []byte{1, 2, 3}, PreviousJournalDigest: make([]byte, 32),
		SessionChallenge: make([]byte, 32),
		ReportProof: &agentv1.ReportProof{
			AgentId: node.AgentID.String(), KeyId: "node", SessionId: sessionID.String(), ReportSequence: 1,
		},
	}
	proof.JournalDigest = append(proof.JournalDigest, make([]byte, 29)...)
	proof.SessionChallenge[0] = 1
	proof.ReportProof.SessionChallenge = proof.SessionChallenge
	ref := ports.AgentCheckpointRef{AgentID: node.AgentID, TrustGeneration: node.TrustGeneration}
	store := &journalStore{a: signer.JournalAuthority{
		Installation: f.store.auth.Installation, IdentityWriter: trust.Signer, Identity: node, Key: f.store.auth.Key,
		Session: signer.ReportSession{
			Writer: trust.Signer, Ref: ports.AgentSessionRef{SessionID: sessionID, AgentID: node.AgentID,
				EnrollmentGeneration: node.EnrollmentGeneration, TrustGeneration: node.TrustGeneration},
			TargetID: node.TargetID, KeyID: proof.ReportProof.KeyId, Challenge: ports.SessionChallenge(proof.SessionChallenge),
		},
		HeadWriter: trust.Signer,
	}}
	journal, err := signer.NewJournal(store, testkit.NewClock(startTime))
	requireNoError(t, err)
	return &journalFixture{service: journal, store: store, nodeKey: f.identity, cpKey: f.key, ref: ref, proof: proof}
}

func (f *journalFixture) submit(t *testing.T) (ports.JournalCheckpoint, error) {
	t.Helper()
	body, err := workcodec.SigningInput(f.proof)
	requireNoError(t, err)
	f.proof.ReportProof.Signature = ed25519.Sign(f.nodeKey, body)
	wire, err := workcodec.Canonical(f.proof)
	requireNoError(t, err)
	return f.service.VerifyAndAdvanceJournal(t.Context(), f.ref, ports.SignedJournalProof(ports.NewWirePayload(wire)))
}

func TestJournalAdvancesOnlyVerifiedChain(t *testing.T) {
	f := newJournalFixture(t)
	first, err := f.submit(t)
	requireNoError(t, err)
	if first.Counter != 0 || f.store.advances != 1 {
		t.Fatal("initial proof was not persisted")
	}
	_, err = f.submit(t)
	requireNoError(t, err)
	if f.store.advances != 1 {
		t.Fatal("proof replay advanced the journal")
	}
	f.proof.ReportProof.JournalCounter = 2
	f.proof.PreviousJournalDigest = first.Digest[:]
	f.proof.JournalDigest[0] ^= 1
	_, err = f.submit(t)
	requireDenied(t, err)
	f.proof.ReportProof.JournalCounter = 1
	f.store.a.HeadWriter = 99
	_, err = f.submit(t)
	requireDenied(t, err)
	f.store.a.HeadWriter = trust.Signer
	next, err := f.submit(t)
	requireNoError(t, err)
	if next.Counter != 1 || next.PreviousDigest != first.Digest || f.store.advances != 2 {
		t.Fatal("journal did not advance exactly once")
	}
}

func TestHistoryRegressionRequiresBothCPSignatures(t *testing.T) {
	f := newJournalFixture(t)
	current, digest := f.hello(t, 5)
	f.store.a.Hello = current
	identity := f.store.a.Identity
	prior := &agentv1.ReceiptAck{
		AgentId: identity.AgentID.String(), KeyId: f.store.a.Key.ID,
		TrustGeneration: uint64(identity.TrustGeneration), EnrollmentGeneration: uint64(identity.EnrollmentGeneration),
		CommittedReportSequence: 6,
	}
	preimage, err := workcodec.SigningInput(prior)
	requireNoError(t, err)
	signature, err := f.cpKey.Sign(preimage)
	requireNoError(t, err)
	f.proof.HistoryRegression = &agentv1.HistoryRegression{
		HelloSigningDigest: digest[:], LastReceiptSequence: 6,
		CommittedEvidence: &agentv1.HistoryRegression_PreviousAck{PreviousAck: prior},
	}
	prior.Signature = make([]byte, 64)
	_, err = f.submit(t)
	requireDenied(t, err)
	prior.Signature = signature
	f.proof.HistoryRegression.LastReceiptSequence = 7
	_, err = f.submit(t)
	requireDenied(t, err)
	f.proof.HistoryRegression.LastReceiptSequence = 6
	if f.store.a.Installation.Held || f.store.advances != 0 {
		t.Fatal("invalid regression claim changed installation trust")
	}
	_, err = f.submit(t)
	if !errors.Is(err, trust.ErrHistoryRegressed) || !f.store.a.Installation.Held || f.store.held != digest || f.store.advances != 0 {
		t.Fatalf("signed regression was not committed as a hold: %v", err)
	}
}

func (f *journalFixture) hello(t *testing.T, sequence uint64) (ports.SignedCheckpoint, work.Digest) {
	t.Helper()
	node, session := f.store.a.Identity, f.store.a.Session
	hello := &agentv1.HelloResult{
		AgentId: node.AgentID.String(), ProtocolVersion: 1, SessionId: session.Ref.SessionID.String(),
		TrustGeneration: uint64(node.TrustGeneration), EnrollmentGeneration: uint64(node.EnrollmentGeneration),
		SessionChallenge: session.Challenge[:], LastReceiptSequence: sequence,
		CheckpointProof: &agentv1.CheckpointProof{KeyId: f.store.a.Key.ID, ClientNonce: make([]byte, 32), ExpiresAt: timestamppb.New(startTime.Add(time.Minute))},
	}
	body, err := workcodec.SigningInput(hello)
	requireNoError(t, err)
	hello.CheckpointProof.Signature, err = f.cpKey.Sign(body)
	requireNoError(t, err)
	raw, err := workcodec.Canonical(hello)
	requireNoError(t, err)
	return ports.SignedCheckpoint(ports.NewWirePayload(raw)), sha256.Sum256(body)
}
