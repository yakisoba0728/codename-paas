package agent_test

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/agent/journal"
	"github.com/codename-dev/codename/internal/agent/session"
	"github.com/codename-dev/codename/internal/cp/gateway"
	"github.com/codename-dev/codename/internal/cp/signer"
	"github.com/codename-dev/codename/internal/domain/trust"
	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/codename-dev/codename/internal/workcodec"
)

type regressionAuthority struct {
	*control
	outcome chan error
}

type regressionTx struct {
	authority signer.JournalAuthority
	held      work.Digest
}

func (tx *regressionTx) InJournal(ctx context.Context, _ ports.AgentCheckpointRef, check func(context.Context, signer.JournalTx) error) error {
	return check(ctx, tx)
}

func (tx *regressionTx) JournalAuthority(context.Context) (signer.JournalAuthority, error) {
	return tx.authority, nil
}

func (*regressionTx) AdvanceJournal(context.Context, ports.JournalCheckpoint) error {
	return nil
}

func (tx *regressionTx) HoldInstallation(_ context.Context, digest work.Digest) error {
	tx.held = digest
	return nil
}

func (a regressionAuthority) Confirm(ctx context.Context, peer gateway.Peer, cp *agentv1.HelloResult, proof *agentv1.JournalProof) (agentv1.ObservationMode, error) {
	if proof.HistoryRegression == nil {
		return a.control.Confirm(ctx, peer, cp, proof)
	}
	now := time.Now()
	h := peer.Identity
	id := func(raw string) work.ID { v, _ := work.ParseID(raw); return v }
	rawHello, err := workcodec.Canonical(cp)
	if err != nil {
		return 0, err
	}
	node := trust.Identity{
		Target:  trust.Target{InstallationID: id(h.InstallationId), OrganizationID: id(h.OrgId), TargetID: id(h.TargetId), Kind: trust.Server},
		AgentID: id(h.AgentId), TrustGeneration: work.Generation(h.TrustGeneration), EnrollmentGeneration: work.Generation(h.EnrollmentGeneration),
		PublicKey: [32]byte(a.node), SealingKeyID: work.Digest{1},
	}
	node.Current = trust.Certificate{Fingerprint: peer.Fingerprint, IssuedAt: now.Add(-time.Hour),
		Certificate: ports.Certificate{ExpiresAt: peer.ExpiresAt}, TrustGeneration: node.TrustGeneration, EnrollmentGeneration: node.EnrollmentGeneration}
	key := signer.KeyRecord{Writer: trust.Signer, ID: cpKeyID, Public: [32]byte(a.key.Public().(ed25519.PublicKey)),
		InstallationID: node.InstallationID, Generation: node.TrustGeneration, NotBefore: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour)}
	tx := &regressionTx{authority: signer.JournalAuthority{
		Installation: trust.InstallState{Writer: trust.Signer, Generation: node.TrustGeneration},
		Identity:     node, IdentityWriter: trust.Signer, HeadWriter: trust.Signer, Key: key,
		Hello: ports.SignedCheckpoint(ports.NewWirePayload(rawHello)),
		Session: signer.ReportSession{Writer: trust.Signer, TargetID: node.TargetID, KeyID: nodeKeyID,
			Challenge: ports.SessionChallenge(cp.SessionChallenge),
			Ref: ports.AgentSessionRef{SessionID: id(cp.SessionId), AgentID: node.AgentID,
				EnrollmentGeneration: node.EnrollmentGeneration, TrustGeneration: node.TrustGeneration}},
	}}
	verifier, err := signer.NewJournal(tx, testkit.NewClock(now))
	if err != nil {
		return 0, err
	}
	body, err := workcodec.Canonical(proof)
	if err != nil {
		return 0, err
	}
	_, err = verifier.VerifyAndAdvanceJournal(ctx, ports.AgentCheckpointRef{AgentID: node.AgentID, TrustGeneration: node.TrustGeneration},
		ports.SignedJournalProof(ports.NewWirePayload(body)))
	if errors.Is(err, trust.ErrHistoryRegressed) != (tx.held != (work.Digest{})) {
		err = errAuthority
	}
	a.outcome <- err
	if errors.Is(err, trust.ErrHistoryRegressed) {
		return workcodec.Diverged, nil
	}
	return 0, err
}

func TestEnvelopeHistoryRegression(t *testing.T) {
	for _, mode := range []string{"same resource", "other resource", "other trust generation", "no regression"} {
		t.Run(mode, func(t *testing.T) {
			v := compatibility("0.1.0", 1)
			pki := newPKI(t)
			c := newControl(t, pki)
			c.watermarks[uuid(7)] = 3
			a := regressionAuthority{control: c, outcome: make(chan error, 1)}
			g := &gateway.Gateway{Authority: a, Inbox: c, Relay: c, Compatibility: v}
			server, err := g.Operations(pki.server, pki.roots)
			must(t, err)
			f := fixture{control: c, pki: pki, client: newClient(t, serve(t, server), pki, pki.client),
				path: filepath.Join(t.TempDir(), "journal.sqlite"), engine: engine{applied: make(chan uint64, 1)}}
			prior := envelope(t, c, 20, 5, 1)
			if mode == "same resource" {
				j, err := journal.Open(t.Context(), f.path, identity().AgentId)
				must(t, err)
				_, _, err = j.Accept(t.Context(), prior, nodeKeyID)
				must(t, err)
				must(t, j.Close())
				_, done := f.start(t, v)
				if err := wait(t, a.outcome); !errors.Is(err, trust.ErrHistoryRegressed) {
					t.Fatalf("expected envelope-only regression, got %v", err)
				}
				if err := wait(t, done); !errors.Is(err, session.ErrDiverged) || len(f.engine.applied) != 0 {
					t.Fatalf("regressed history did not stop effects: %v", err)
				}
				return
			}
			submitNonRegressedEnvelope(t, f, prior, mode)
			if err := wait(t, a.outcome); !errors.Is(err, trust.ErrDenied) {
				t.Fatalf("unrelated envelope changed history: %v", err)
			}
		})
	}
}

func submitNonRegressedEnvelope(t *testing.T, f fixture, prior *agentv1.SignedEnvelope, mode string) {
	t.Helper()
	switch mode {
	case "other resource":
		f.control.watermarks = map[string]uint64{uuid(9): 3}
	case "other trust generation":
		prior.TrustGeneration++
	case "no regression":
		f.control.watermarks[prior.ResourceId] = prior.ResourceGeneration
	}
	var err error
	prior.Signature, err = sign(f.control.key, prior)
	must(t, err)
	stream := f.client.Open(t.Context())
	defer func() { _ = stream.CloseRequest(); _ = stream.CloseResponse() }()
	hello := identity()
	hello.JournalInstance, hello.JournalDigest, hello.ClientNonce = uuid(99), make([]byte, 32), make([]byte, 32)
	hello.AgentVersion, hello.ProtocolVersion, hello.MinProtocolVersion, hello.JournalSchemaVersion = "0.1.0", 1, 1, journal.SchemaVersion
	must(t, stream.Send(hello))
	frame, err := stream.Receive()
	must(t, err)
	cp := frame.(*agentv1.HelloResult)
	input, err := workcodec.SigningInput(cp)
	must(t, err)
	digest := sha256.Sum256(input)
	proof := &agentv1.JournalProof{JournalInstance: hello.JournalInstance, JournalDigest: hello.JournalDigest,
		PreviousJournalDigest: make([]byte, 32), SessionChallenge: cp.SessionChallenge,
		ReportProof: &agentv1.ReportProof{SessionId: cp.SessionId, AgentId: cp.AgentId, KeyId: nodeKeyID,
			SessionChallenge: cp.SessionChallenge, ReportSequence: 1},
		HistoryRegression: workcodec.RegressionFromEnvelope(prior)}
	proof.HistoryRegression.HelloSigningDigest = digest[:]
	proof.ReportProof.Signature, err = sign(f.pki.client.PrivateKey.(ed25519.PrivateKey), proof)
	must(t, err)
	must(t, stream.Send(proof))
	_, err = stream.Receive()
	if err == nil {
		t.Fatal("unrelated regression proof completed the hello")
	}
}
