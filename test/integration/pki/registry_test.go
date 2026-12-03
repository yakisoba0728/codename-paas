package pki_test

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/pki"
	"github.com/codename-dev/codename/internal/cp/signer"
	"github.com/codename-dev/codename/internal/domain/trust"
	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/codename-dev/codename/internal/workcodec"
	"google.golang.org/protobuf/types/known/timestamppb"
)

var startTime = time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)

type registryFixture struct {
	registry *signer.Registry
	ca       *countingAuthority
	store    *registrationStore
	clock    *testkit.Clock
	root     []byte
	input    signer.Enrollment
	identity ed25519.PrivateKey
	seal     *ecdh.PrivateKey
	ref      ports.EnrollmentRef
	approval trust.Approval
}

type countingAuthority struct {
	*pki.Authority
	issues atomic.Uint64
}

func (a *countingAuthority) Issue(peer ports.PeerIdentity, enrollment, generation work.Generation, key [32]byte, now, expires time.Time) (ports.Certificate, work.Digest, error) {
	a.issues.Add(1)
	return a.Authority.Issue(peer, enrollment, generation, key, now, expires)
}

func newRegistryFixture(t *testing.T) *registryFixture {
	t.Helper()
	clock := testkit.NewClock(startTime)
	root, caKey, err := pki.CreateRoot(startTime, 7*trust.CertificateLifetime)
	requireNoError(t, err)
	t.Cleanup(func() { clear(caKey) })
	ca, err := pki.New(root, caKey)
	requireNoError(t, err)
	store := &registrationStore{state: registrationTx{
		state:      trust.InstallState{Writer: trust.Signer, Generation: 4},
		challenges: make(map[work.ID]signer.Challenge),
		seals:      make(map[work.Digest]bool),
	}}
	tokens, err := signer.NewEnrollmentTokens(clock, [32]byte{1})
	requireNoError(t, err)
	authority := &countingAuthority{Authority: ca}
	registry, err := signer.NewRegistry(store, tokenLocator{store: store, tokens: tokens}, authority, clock, id.Random{}, [32]byte{2})
	requireNoError(t, err)
	scope := trust.EnrollmentScope{
		Target: trust.Target{InstallationID: identifier(1), OrganizationID: identifier(2), TargetID: identifier(3), Kind: trust.Server},
		Roles:  []work.AgentRole{work.RoleWorkload}, TrustGeneration: 4,
	}
	token, mac, row, err := tokens.Mint(identifier(4), scope)
	requireNoError(t, err)
	t.Cleanup(token.Destroy)
	store.state.mac, store.state.token = mac, row
	_, identity, err := ed25519.GenerateKey(rand.Reader)
	requireNoError(t, err)
	seal := newSeal(t)
	csr := newCSR(t, identity)
	ref := ports.EnrollmentRef{OperationID: ports.OperationID(identifier(5)), NodeID: identifier(6)}
	human, err := model.NewSubject(ports.SubjectID(identifier(7)), model.SubjectHuman)
	requireNoError(t, err)
	approval := trust.Approval{
		Writer: trust.API, EnrollmentID: row.EnrollmentID, Scope: scope,
		CSRDigest: sha256.Sum256(csr), OperationID: ref.OperationID, AgentID: ref.NodeID,
		Approver: human, MFAChallengeID: ports.ChallengeID(identifier(8)), MFAConsumedAt: startTime,
	}
	return &registryFixture{
		registry: registry, ca: authority, store: store, clock: clock, root: root, ref: ref, approval: approval,
		input: signer.Enrollment{Scope: scope, Token: token, CSR: csr}, identity: identity, seal: seal,
	}
}

func newCSR(t *testing.T, identity ed25519.PrivateKey) []byte {
	t.Helper()
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, identity)
	requireNoError(t, err)
	return csr
}

func newSeal(t *testing.T) *ecdh.PrivateKey {
	t.Helper()
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	requireNoError(t, err)
	return private
}

func (f *registryFixture) enrollProof(t *testing.T) (work.ID, signer.SealProof) {
	t.Helper()
	challenge, err := f.registry.BeginEnrollment(t.Context(), f.input)
	requireNoError(t, err)
	binding := f.binding(challenge, agentv1.SealingBindingMode_SEALING_BINDING_MODE_ENROLL)
	requireNoError(t, f.input.Token.Reveal(func(raw []byte) error {
		digest := sha256.Sum256(raw)
		binding.EnrollmentTokenDigest = digest[:]
		return nil
	}))
	return challenge.ID, proveSeal(t, binding, f.identity, f.seal)
}

func (f *registryFixture) binding(challenge workcodec.SealChallenge, mode agentv1.SealingBindingMode) *agentv1.SealingKeyBinding {
	scope := f.input.Scope
	digest := sha256.Sum256(f.identity.Public().(ed25519.PublicKey))
	binding := &agentv1.SealingKeyBinding{
		Mode: mode, InstallationId: scope.InstallationID.String(), OrgId: scope.OrganizationID.String(),
		TargetId: scope.TargetID.String(), TrustGeneration: uint64(scope.TrustGeneration),
		IdentityPublicKeyDigest: digest[:], Purpose: "secret-delivery",
		Challenge: &agentv1.SealingKeyChallenge{
			ChallengeId: challenge.ID.String(), Nonce: challenge.Nonce[:], ExpiresAt: timestamppb.New(challenge.ExpiresAt),
			EphemeralPublicKey: challenge.EphemeralPublicKey[:],
		},
	}
	if mode != agentv1.SealingBindingMode_SEALING_BINDING_MODE_ENROLL {
		binding.AgentId = f.ref.NodeID.String()
		binding.EnrollmentGeneration = uint64(f.store.state.node.EnrollmentGeneration)
	}
	return binding
}

func proveSeal(t *testing.T, binding *agentv1.SealingKeyBinding, identity ed25519.PrivateKey, key *ecdh.PrivateKey) signer.SealProof {
	t.Helper()
	public := key.PublicKey().Bytes()
	id := sha256.Sum256(public)
	binding.DeliveryPublicKey, binding.DeliveryKeyId = public, id[:]
	preimage, err := workcodec.SigningInput(binding)
	requireNoError(t, err)
	other, err := ecdh.X25519().NewPublicKey(binding.Challenge.EphemeralPublicKey)
	requireNoError(t, err)
	shared, err := key.ECDH(other)
	requireNoError(t, err)
	proofKey, err := hkdf.Key(sha256.New, shared, binding.Challenge.Nonce, "codename.agent.v1/sealing-key-pop/1", 32)
	requireNoError(t, err)
	proof := hmac.New(sha256.New, proofKey)
	digest := sha256.Sum256(preimage)
	_, _ = proof.Write(digest[:])
	return signer.SealProof{PublicKey: [32]byte(public), KeyID: id, Possession: proof.Sum(nil), IdentitySignature: ed25519.Sign(identity, preimage)}
}

func (f *registryFixture) issue(t *testing.T) (ports.Certificate, ports.AuthenticatedAgent) {
	t.Helper()
	challenge, proof := f.enrollProof(t)
	_, err := f.registry.AcceptEnrollment(t.Context(), f.input, challenge, proof)
	requireNoError(t, err)
	f.store.state.approval = f.approval
	credential := secretvalue.New(f.input.CSR)
	defer credential.Destroy()
	cert, err := f.registry.IssueApprovedIdentity(t.Context(), f.ref, credential)
	requireNoError(t, err)
	return cert, f.peer()
}

func (f *registryFixture) peer() ports.AuthenticatedAgent {
	node := f.store.state.node
	return ports.AuthenticatedAgent{
		Peer: ports.PeerIdentity{InstallationID: node.InstallationID, OrganizationID: node.OrganizationID, AgentID: node.AgentID,
			TargetID: node.TargetID, CertificateDigest: node.Current.Fingerprint},
		EnrollmentGeneration: node.EnrollmentGeneration, Roles: node.Roles,
	}
}

func TestEnrollmentRequiresBothProofsAndExactApproval(t *testing.T) {
	f := newRegistryFixture(t)
	challenge, good := f.enrollProof(t)
	for _, tc := range []struct {
		name   string
		mutate func(*signer.SealProof)
	}{
		{"missing possession", func(p *signer.SealProof) { p.Possession = nil }},
		{"missing identity signature", func(p *signer.SealProof) { p.IdentitySignature = nil }},
		{"wrong key ID", func(p *signer.SealProof) { p.KeyID[0] ^= 1 }},
		{"bogus possession", func(p *signer.SealProof) { p.Possession = make([]byte, 32) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			proof := good
			tc.mutate(&proof)
			_, err := f.registry.AcceptEnrollment(t.Context(), f.input, challenge, proof)
			requireDenied(t, err)
			if f.store.state.token.Used || f.store.state.challenges[challenge].Consumed {
				t.Fatal("invalid proof consumed registration")
			}
		})
	}
	different := f.input
	var err error
	different.CSR, err = x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{"node.example.test"}}, f.identity)
	requireNoError(t, err)
	_, err = f.registry.AcceptEnrollment(t.Context(), different, challenge, good)
	requireDenied(t, err)
	found, err := f.registry.AcceptEnrollment(t.Context(), f.input, challenge, good)
	requireNoError(t, err)
	if found.EnrollmentID != f.approval.EnrollmentID {
		t.Fatal("wrong enrollment record")
	}
	_, err = f.registry.AcceptEnrollment(t.Context(), f.input, challenge, good)
	requireDenied(t, err)
	credential := secretvalue.New(f.input.CSR)
	defer credential.Destroy()
	for _, tc := range []struct {
		name   string
		change func(*trust.Approval)
	}{
		{"missing MFA", func(a *trust.Approval) { a.MFAChallengeID = ports.ChallengeID{} }},
		{"wrong fingerprint", func(a *trust.Approval) { a.CSRDigest[0] ^= 1 }},
		{"untrusted writer", func(a *trust.Approval) { a.Writer = 99 }},
		{"revoked approver", func(a *trust.Approval) { a.Revoked = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f.store.state.approval = f.approval
			tc.change(&f.store.state.approval)
			_, err := f.registry.IssueApprovedIdentity(t.Context(), f.ref, credential)
			requireDenied(t, err)
		})
	}
	f.store.state.approval = f.approval
	cert, err := f.registry.IssueApprovedIdentity(t.Context(), f.ref, credential)
	requireNoError(t, err)
	verifyLeaf(t, f, cert, f.peer())
	_, err = f.registry.IssueApprovedIdentity(t.Context(), f.ref, credential)
	requireDenied(t, err)
}

func verifyLeaf(t *testing.T, f *registryFixture, cert ports.Certificate, peer ports.AuthenticatedAgent) {
	t.Helper()
	chain, err := x509.ParseCertificates(cert.ChainDER)
	requireNoError(t, err)
	if len(chain) != 2 || chain[0].NotAfter.Sub(chain[0].NotBefore) != trust.CertificateLifetime {
		t.Fatal("unexpected certificate chain or lifetime")
	}
	if chain[0].Subject.CommonName != "" || len(chain[0].DNSNames) != 0 ||
		!f.identity.Public().(ed25519.PublicKey).Equal(chain[0].PublicKey) {
		t.Fatal("leaf used identity attributes outside the registry")
	}
	requireNoError(t, pki.VerifyPeer(f.root, chain[0].Raw, peer.Peer, peer.EnrollmentGeneration, f.input.Scope.TrustGeneration, f.clock.Now()))
	if err := pki.VerifyPeer(f.root, chain[0].Raw, peer.Peer, peer.EnrollmentGeneration+1, f.input.Scope.TrustGeneration, f.clock.Now()); err == nil {
		t.Fatal("certificate accepted with mismatched generation")
	}
}

func TestTokenScopeExpiryAndAtomicConsumption(t *testing.T) {
	f := newRegistryFixture(t)
	changed := f.input
	changed.Scope.TargetID = identifier(9)
	_, err := f.registry.BeginEnrollment(t.Context(), changed)
	requireDenied(t, err)
	changed = f.input
	changed.Scope.Roles = []work.AgentRole{work.RoleEdge}
	_, err = f.registry.BeginEnrollment(t.Context(), changed)
	requireDenied(t, err)
	challenge, proof := f.enrollProof(t)
	f.clock.Advance(trust.ChallengeLifetime)
	_, err = f.registry.AcceptEnrollment(t.Context(), f.input, challenge, proof)
	requireDenied(t, err)

	challenge, proof = f.enrollProof(t)
	f.store.commitError = errCommit
	_, err = f.registry.AcceptEnrollment(t.Context(), f.input, challenge, proof)
	if !errors.Is(err, errCommit) || f.store.state.token.Used {
		t.Fatal("failed transaction consumed the token")
	}
	f.store.commitError = nil
	concurrent := make(chan error, 2)
	var workers sync.WaitGroup
	for range 2 {
		workers.Go(func() {
			_, err := f.registry.AcceptEnrollment(t.Context(), f.input, challenge, proof)
			concurrent <- err
		})
	}
	workers.Wait()
	close(concurrent)
	accepted := 0
	for err := range concurrent {
		if err == nil {
			accepted++
			continue
		}
		requireDenied(t, err)
	}
	if accepted != 1 {
		t.Fatalf("accepted %d requests", accepted)
	}
	expiring := newRegistryFixture(t)
	expiring.clock.Advance(trust.TokenLifetime)
	_, err = expiring.registry.BeginEnrollment(t.Context(), expiring.input)
	requireDenied(t, err)
}
