package bootstrap

import (
	"crypto/ed25519"
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

type renewalConfirmationCase struct {
	name             string
	lease            func(*agentwire.SessionLease)
	heartbeat        func(*agentwire.Heartbeat)
	ordinary, accept bool
}

func TestRenewalConfirmationBindsPreparedResponse(t *testing.T) {
	private := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	public := private.Public().(ed25519.PublicKey)
	agent, session := work.ID{1}, work.ID{2}
	now := time.Now().UTC()
	authority := agentAuthorityTx{scope: postgres.AgentScope{Agent: agent}, now: now,
		row: postgres.AgentIdentityRow{Trust: 1, Enrollment: 2, Policy: 3},
		key: postgres.WorkSigningKeyRow{ID: "test", Public: [ed25519.PublicKeySize]byte(public)}}

	for _, tc := range []renewalConfirmationCase{
		{name: "matching", accept: true},
		{name: "ordinary signature", ordinary: true},
		{name: "tampered echo", heartbeat: func(h *agentwire.Heartbeat) { h.RenewalLeaseSignature[0] ^= 1 }},
		{name: "next sequence mismatch", heartbeat: func(h *agentwire.Heartbeat) { h.Sequence++ }},
		{name: "another session", lease: func(l *agentwire.SessionLease) { l.SessionId = (work.ID{3}).String() }},
		{name: "another agent", lease: func(l *agentwire.SessionLease) { l.AgentId = (work.ID{3}).String() }},
		{name: "another generation", lease: func(l *agentwire.SessionLease) { l.TrustGeneration++ }},
		{name: "another policy", lease: func(l *agentwire.SessionLease) { l.PolicyGeneration++ }},
		{name: "expired", lease: func(l *agentwire.SessionLease) { l.ExpiresAt = agentwire.Timestamp(now) }},
	} {
		t.Run(tc.name, func(t *testing.T) { testRenewalConfirmation(t, authority, private, session, tc) })
	}
}

func testRenewalConfirmation(t *testing.T, authority agentAuthorityTx, private ed25519.PrivateKey,
	session work.ID, tc renewalConfirmationCase) {
	t.Helper()
	agent, now := authority.scope.Agent, authority.now
	lease := &agentwire.SessionLease{AgentId: agent.String(), SessionId: session.String(), Sequence: 7,
		KeyId: authority.key.ID, TrustGeneration: 1, EnrollmentGeneration: 2, PolicyGeneration: 3,
		IssuedAt: agentwire.Timestamp(now), ExpiresAt: agentwire.Timestamp(now.Add(time.Second))}
	if tc.lease != nil {
		tc.lease(lease)
	}
	input := agentwire.RenewalLeasePrepareInput
	if tc.ordinary {
		input = func(l *agentwire.SessionLease) ([]byte, error) { return agentwire.SigningInput(l) }
	}
	raw, err := input(lease)
	if err != nil {
		t.Fatal(err)
	}
	lease.Signature = ed25519.Sign(private, raw)
	h := &agentwire.Heartbeat{SessionId: session.String(), Sequence: 8, RenewalLeaseSignature: append([]byte(nil), lease.Signature...)}
	if tc.heartbeat != nil {
		tc.heartbeat(h)
	}
	frame, err := agentwire.Encode(h)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := agentwire.Encode(lease)
	if err != nil {
		t.Fatal(err)
	}
	if got := authority.validRenewalHeartbeat(cpipc.AgentRequest{Session: session, Frame: frame, PreparedLease: prepared}); got != tc.accept {
		t.Fatalf("confirmation accepted = %t, want %t", got, tc.accept)
	}
}

func TestPendingRenewalCheckpointIsBoundToDBPredecessor(t *testing.T) {
	a := agentAuthorityTx{cert: sessionCertificate{pending: postgres.AgentCertificateRow{Serial: []byte{1}}, pendingFingerprint: work.Digest{1}}}
	state := postgres.AgentCheckpointRow{Session: work.ID{1}}
	nonce := make([]byte, 32)
	now := time.Now()
	session, err := a.checkpointSessionID(state, nonce, now)
	if err != nil {
		t.Fatal(err)
	}
	cp := &agentwire.HelloResult{SessionId: session.String(), ServerTime: agentwire.Timestamp(now),
		ExpectedJournalDigest: state.Digest[:], CheckpointProof: &agentwire.CheckpointProof{ClientNonce: nonce}}
	req := cpipc.AgentRequest{Session: session}
	if !a.matchesConfirmation(req, state, cp, nil, true) {
		t.Fatal("unchanged predecessor did not match")
	}
	state.Session = work.ID{2}
	if a.matchesConfirmation(req, state, cp, nil, true) {
		t.Fatal("candidate matched a different DB predecessor")
	}
}

func TestPendingRenewalCannotUseOrdinaryWritableConfirmation(t *testing.T) {
	pending := agentAuthorityTx{cert: sessionCertificate{pending: postgres.AgentCertificateRow{Serial: []byte{1}}}}
	state := postgres.AgentCheckpointRow{Session: work.ID{1}}
	candidate, err := pending.checkpointSessionID(state, make([]byte, 32), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name      string
		authority agentAuthorityTx
		session   work.ID
	}{
		{name: "pending certificate", authority: pending, session: state.Session},
		{name: "pending checkpoint presented as current", session: candidate},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.authority.confirmWritable(t.Context(), postgres.AgentCheckpointRow{Session: tc.session}, nil, false)
			if !errors.Is(err, cpipc.ErrDenied) {
				t.Fatalf("unsigned renewal takeover returned %v", err)
			}
		})
	}
}
