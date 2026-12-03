package pki_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"github.com/codename-dev/codename/internal/cp/signer"
	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/workcodec"
)

func TestEnrollmentPollBindsRequestChallengeAndCSRKey(t *testing.T) {
	f := newRegistryFixture(t)
	challenge, proof := f.enrollProof(t)
	receipt, err := f.registry.AcceptEnrollment(t.Context(), f.input, challenge, proof)
	requireNoError(t, err)
	if receipt.PollChallenge == (work.Digest{}) || receipt.ExpiresAt != f.store.state.token.ExpiresAt {
		t.Fatal("missing poll challenge or request deadline")
	}
	poll := &agentv1.EnrollmentPoll{EnrollmentId: receipt.EnrollmentID.String(), Challenge: receipt.PollChallenge[:]}
	poll.Proof = signMessage(t, poll, f.identity)
	signed := encodeReport(t, poll)
	pending, err := f.registry.PollEnrollment(t.Context(), signed)
	requireNoError(t, err)
	if pending.Phase != signer.EnrollmentPending || pending.EnrollmentReceipt != receipt {
		t.Fatal("unexpected pending response")
	}

	checkPollDenials(t, f, poll)

	f.store.state.approval = f.approval
	credential := secretvalue.New(f.input.CSR)
	defer credential.Destroy()
	certificate, err := f.registry.IssueApprovedIdentity(t.Context(), f.ref, credential)
	requireNoError(t, err)
	issued, err := f.registry.PollEnrollment(t.Context(), signed)
	requireNoError(t, err)
	if issued.Phase != signer.EnrollmentIssued || issued.EnrollmentReceipt != receipt ||
		issued.AgentID != f.ref.NodeID || issued.EnrollmentGeneration != 1 ||
		issued.TrustGeneration != f.input.Scope.TrustGeneration || !bytes.Equal(issued.Certificate.ChainDER, certificate.ChainDER) {
		t.Fatal("unexpected issued response")
	}
}

func checkPollDenials(t *testing.T, f *registryFixture, valid *agentv1.EnrollmentPoll) {
	t.Helper()
	_, otherKey, err := ed25519.GenerateKey(rand.Reader)
	requireNoError(t, err)
	for _, tc := range []struct {
		name   string
		change func(*agentv1.EnrollmentPoll)
	}{
		{"unsigned", func(m *agentv1.EnrollmentPoll) { m.Proof = nil }},
		{"foreign key", func(m *agentv1.EnrollmentPoll) { m.Proof = signMessage(t, m, otherKey) }},
		{"other request", func(m *agentv1.EnrollmentPoll) { m.EnrollmentId = identifier(23).String() }},
		{"wrong challenge even with matching signature", func(m *agentv1.EnrollmentPoll) {
			m.Challenge[0] ^= 1
			m.Proof = signMessage(t, m, f.identity)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			poll := workcodec.Clone(valid)
			tc.change(poll)
			status, err := f.registry.PollEnrollment(t.Context(), encodeReport(t, poll))
			requireDenied(t, err)
			if status.Phase != 0 || len(status.Certificate.ChainDER) != 0 {
				t.Fatal("denied poll returned enrollment status")
			}
		})
	}
}

func signMessage(t *testing.T, message workcodec.Message, key ed25519.PrivateKey) []byte {
	t.Helper()
	body, err := workcodec.SigningInput(message)
	requireNoError(t, err)
	return ed25519.Sign(key, body)
}

func encodeReport(t *testing.T, message workcodec.Message) ports.SignedReport {
	t.Helper()
	body, err := workcodec.Canonical(message)
	requireNoError(t, err)
	return ports.SignedReport(ports.NewWirePayload(body))
}
