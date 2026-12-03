package pki_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"slices"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/cp/signer"
	"github.com/codename-dev/codename/internal/domain/trust"
	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/workcodec"
)

func TestCertificateRenewalOverlapAndRevocation(t *testing.T) {
	f := fixedCSRFixture(t)
	_, old := f.issue(t)
	node := f.store.state.node
	session := signer.ReportSession{
		Writer: trust.Signer, TargetID: node.TargetID, KeyID: "node-key", Challenge: ports.SessionChallenge{1},
		Ref: ports.AgentSessionRef{
			SessionID: identifier(20), AgentID: node.AgentID,
			EnrollmentGeneration: node.EnrollmentGeneration, TrustGeneration: node.TrustGeneration,
		},
	}
	f.store.state.session = session
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "untrusted subject"}, DNSNames: []string{"node.example.test"},
	}, f.identity)
	requireNoError(t, err)
	renewal := &agentv1.CertificateRenewal{
		CsrDer: csr, EnrollmentGeneration: uint64(node.EnrollmentGeneration), TrustGeneration: uint64(node.TrustGeneration),
		ReportProof: &agentv1.ReportProof{
			SessionId: session.Ref.SessionID.String(), AgentId: node.AgentID.String(), KeyId: session.KeyID,
			SessionChallenge: session.Challenge[:], ReportSequence: 1,
		},
	}
	credential := signedRenewal(t, renewal, f.identity)
	_, err = f.registry.Renew(t.Context(), old, credential)
	requireDenied(t, err)
	f.clock.Advance(trust.CertificateLifetime / 2)
	checkRenewalDenials(t, f, old, renewal)
	cert, err := f.registry.Renew(t.Context(), old, credential)
	requireNoError(t, err)
	current := old
	current.Peer.CertificateDigest = f.store.state.node.Pending.Fingerprint
	verifyLeaf(t, f, cert, current)
	if current.Peer.CertificateDigest == old.Peer.CertificateDigest ||
		f.store.state.node.SealingKeyID != sha256.Sum256(f.seal.PublicKey().Bytes()) ||
		f.store.state.node.Current.Fingerprint != old.Peer.CertificateDigest {
		t.Fatal("renewal did not issue a pending certificate while retaining the current identity")
	}

	f.clock.Advance(time.Minute)
	requireNoError(t, f.registry.AuthorizePeer(t.Context(), old))
	f.store.state.session.Ref.SessionID = identifier(23)
	f.store.state.session.Challenge[0]++
	_, err = f.registry.Renew(t.Context(), old, credential)
	requireDenied(t, err)
	renewal.ReportProof.SessionId = f.store.state.session.Ref.SessionID.String()
	renewal.ReportProof.SessionChallenge = f.store.state.session.Challenge[:]
	replay, err := f.registry.Renew(t.Context(), old, signedRenewal(t, renewal, f.identity))
	requireNoError(t, err)
	if !bytes.Equal(replay.ChainDER, cert.ChainDER) || !replay.ExpiresAt.Equal(cert.ExpiresAt) || f.ca.issues.Load() != 2 {
		t.Fatal("renewal retry must recover the same certificate")
	}

	pending := f.store.state.node.Pending
	f.store.state.node.Pending.Revoked = true
	_, err = f.registry.Renew(t.Context(), old, signedRenewal(t, renewal, f.identity))
	requireDenied(t, err)
	requireDenied(t, f.registry.ConfirmRenewalHello(t.Context(), current))
	f.store.state.node.Pending = pending
	f.store.state.node.Pending.TrustGeneration++
	_, err = f.registry.Renew(t.Context(), old, signedRenewal(t, renewal, f.identity))
	requireDenied(t, err)
	f.store.state.node.Pending = pending

	requireNoError(t, f.registry.AuthorizePeer(t.Context(), current))
	requireNoError(t, f.registry.ConfirmRenewalHello(t.Context(), current))
	f.clock.Advance(trust.RenewalOverlap - time.Second)
	requireNoError(t, f.registry.ConfirmRenewalHello(t.Context(), current))
	requireNoError(t, f.registry.AuthorizePeer(t.Context(), old))
	f.clock.Advance(time.Second)
	requireDenied(t, f.registry.AuthorizePeer(t.Context(), old))
	if !slices.Equal(f.store.state.renewalEvents, []signer.RenewalEvent{signer.RenewalIssued, signer.RenewalReclaimed, signer.RenewalActivated}) {
		t.Fatalf("unexpected renewal audit events: %v", f.store.state.renewalEvents)
	}

	f.store.state.state.Generation++
	requireDenied(t, f.registry.AuthorizePeer(t.Context(), current))
	f.store.state.state.Generation--
	f.store.state.node.Revoked = true
	requireDenied(t, f.registry.AuthorizePeer(t.Context(), current))
}

func signedRenewal(t *testing.T, message *agentv1.CertificateRenewal, key ed25519.PrivateKey) ports.SignedReport {
	t.Helper()
	if message.ReportProof != nil {
		message.ReportProof.Signature = signMessage(t, message, key)
	}
	return encodeReport(t, message)
}

func checkRenewalDenials(t *testing.T, f *registryFixture, peer ports.AuthenticatedAgent, valid *agentv1.CertificateRenewal) {
	t.Helper()
	_, otherKey, err := ed25519.GenerateKey(rand.Reader)
	requireNoError(t, err)
	otherCSR := newCSR(t, otherKey)
	for _, tc := range []struct {
		name   string
		change func(*agentv1.CertificateRenewal)
	}{
		{"missing report proof", func(m *agentv1.CertificateRenewal) { m.ReportProof = nil }},
		{"other session challenge", func(m *agentv1.CertificateRenewal) { m.ReportProof.SessionChallenge[0] ^= 1 }},
		{"previous session", func(m *agentv1.CertificateRenewal) { m.ReportProof.SessionId = identifier(21).String() }},
		{"other agent", func(m *agentv1.CertificateRenewal) { m.ReportProof.AgentId = identifier(22).String() }},
		{"stale enrollment generation", func(m *agentv1.CertificateRenewal) { m.EnrollmentGeneration-- }},
		{"stale trust generation", func(m *agentv1.CertificateRenewal) { m.TrustGeneration-- }},
		{"different CSR key", func(m *agentv1.CertificateRenewal) { m.CsrDer = otherCSR }},
		{"invalid PKCS#10 signature", func(m *agentv1.CertificateRenewal) { m.CsrDer[len(m.CsrDer)-1] ^= 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			message := workcodec.Clone(valid)
			tc.change(message)
			_, err := f.registry.Renew(t.Context(), peer, signedRenewal(t, message, f.identity))
			requireDenied(t, err)
		})
	}
	_, err = f.registry.Renew(t.Context(), peer, signedRenewal(t, workcodec.Clone(valid), otherKey))
	requireDenied(t, err)
	f.store.state.session.Ref.TrustGeneration--
	_, err = f.registry.Renew(t.Context(), peer, signedRenewal(t, workcodec.Clone(valid), f.identity))
	requireDenied(t, err)
	f.store.state.session.Ref.TrustGeneration++
	if f.ca.issues.Load() != 1 {
		t.Fatal("denied renewal reached the certificate authority")
	}
}

func TestExpiredReturnRequiresApprovedNewKey(t *testing.T) {
	f := fixedCSRFixture(t)
	_, expired := f.issue(t)
	_, err := f.registry.BeginReturn(t.Context(), expired, f.input.Scope.TrustGeneration)
	requireDenied(t, err)
	f.clock.Advance(trust.CertificateLifetime)
	requireDenied(t, f.registry.AuthorizePeer(t.Context(), expired))
	challenge, err := f.registry.BeginReturn(t.Context(), expired, f.input.Scope.TrustGeneration)
	requireNoError(t, err)
	challenge = fixedReturnChallenge(t, f, challenge)
	id := challenge.ID
	binding := f.binding(challenge, agentv1.SealingBindingMode_SEALING_BINDING_MODE_RETURN)
	credential := secretvalue.New(f.input.CSR)
	defer credential.Destroy()
	request := signer.ReturnRequest{
		Peer: expired, TrustGeneration: f.input.Scope.TrustGeneration, Approval: f.ref,
		CSR: credential, ChallengeID: id, Seal: proveSeal(t, binding, f.identity, f.seal),
	}
	_, err = f.registry.Return(t.Context(), request)
	requireDenied(t, err)
	request.Seal = proveSeal(t, binding, f.identity, fixedReturnKey(t))
	preimage, err := workcodec.SigningInput(binding)
	requireNoError(t, err)
	bodyDigest := sha256.Sum256(preimage)
	assertLifecycleHex(t, "return binding SHA-256", bodyDigest[:], "518a4379512ef89f13e22b6e45db082c9dc85bfc7c8a19257f4aae71a8b4ad6b")
	assertLifecycleHex(t, "return Ed25519 signature", request.Seal.IdentitySignature, "34c2f8dd477c36c211a356c7b51101ee90def54ce0e6ec8abcbc21623c71062df0bb351efe85849af126cb983edad9ad50dd8acfc32d29c6cc9b94bdcb489205")
	assertLifecycleHex(t, "return X25519 possession proof", request.Seal.Possession, "7dd48151cbe199200bad06742e7ca6b511d2c944d2dabeae0bb7163b0e786b17")
	_, err = f.registry.Return(t.Context(), request)
	requireDenied(t, err)

	approval := f.approval
	approval.EnrollmentGeneration = expired.EnrollmentGeneration
	approval.CertificateFingerprint = expired.Peer.CertificateDigest
	approval.SealingKeyID = request.Seal.KeyID
	f.store.state.returnApproval = approval
	_, foreignKey, err := ed25519.GenerateKey(rand.Reader)
	requireNoError(t, err)
	foreignCSR := newCSR(t, foreignKey)
	foreignCredential := secretvalue.New(foreignCSR)
	defer foreignCredential.Destroy()
	foreignRequest := request
	foreignRequest.CSR = foreignCredential
	f.store.state.returnApproval.CSRDigest = sha256.Sum256(foreignCSR)
	_, err = f.registry.Return(t.Context(), foreignRequest)
	requireDenied(t, err)
	f.store.state.returnApproval = approval
	if f.ca.issues.Load() != 1 {
		t.Fatal("denied return reached the certificate authority")
	}
	cert, err := f.registry.Return(t.Context(), request)
	requireNoError(t, err)
	current := f.peer()
	verifyLeaf(t, f, cert, current)
	if current.EnrollmentGeneration != expired.EnrollmentGeneration+1 ||
		f.store.state.node.SealingKeyID != request.Seal.KeyID {
		t.Fatal("return did not rotate seal and enrollment generation")
	}
	requireDenied(t, f.registry.AuthorizePeer(t.Context(), expired))
	f.clock.Advance(2 * trust.ChallengeLifetime)
	replay, err := f.registry.Return(t.Context(), request)
	requireNoError(t, err)
	if !bytes.Equal(replay.ChainDER, cert.ChainDER) || !replay.ExpiresAt.Equal(cert.ExpiresAt) || f.ca.issues.Load() != 2 {
		t.Fatal("return retry must recover the original certificate")
	}
	other := request
	other.Seal = proveSeal(t, binding, f.identity, newSeal(t))
	_, err = f.registry.Return(t.Context(), other)
	requireDenied(t, err)
	other = request
	other.ChallengeID = identifier(99)
	_, err = f.registry.Return(t.Context(), other)
	requireDenied(t, err)
	other = request
	other.Peer.Peer.CertificateDigest[0] ^= 1
	_, err = f.registry.Return(t.Context(), other)
	requireDenied(t, err)

	rotate(t, f, newSeal(t))
	_, err = f.registry.Return(t.Context(), request)
	requireDenied(t, err)
}
