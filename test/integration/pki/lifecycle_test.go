package pki_test

import (
	"crypto/sha256"
	"testing"

	"github.com/codename-dev/codename/internal/cp/signer"
	"github.com/codename-dev/codename/internal/domain/trust"
	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/workcodec"
)

func TestCertificateRenewalOverlapAndRevocation(t *testing.T) {
	f := fixedCSRFixture(t)
	_, old := f.issue(t)
	credential := secretvalue.New(f.input.CSR)
	defer credential.Destroy()
	_, err := f.registry.Renew(t.Context(), old, credential)
	requireDenied(t, err)
	f.clock.Advance(trust.CertificateLifetime / 2)
	badCSR := append([]byte(nil), f.input.CSR...)
	badCSR[len(badCSR)-1] ^= 1
	badCredential := secretvalue.New(badCSR)
	defer badCredential.Destroy()
	_, err = f.registry.Renew(t.Context(), old, badCredential)
	requireDenied(t, err)
	cert, err := f.registry.Renew(t.Context(), old, credential)
	requireNoError(t, err)
	current := f.peer()
	verifyLeaf(t, f, cert, current)
	if current.Peer.CertificateDigest == old.Peer.CertificateDigest ||
		f.store.state.node.SealingKeyID != sha256.Sum256(f.seal.PublicKey().Bytes()) {
		t.Fatal("renewal did not rotate certificate alone")
	}
	requireNoError(t, f.registry.AuthorizePeer(t.Context(), current))
	requireNoError(t, f.registry.AuthorizePeer(t.Context(), old))
	_, err = f.registry.Renew(t.Context(), old, credential)
	requireDenied(t, err)
	f.clock.Advance(trust.RenewalOverlap)
	requireDenied(t, f.registry.AuthorizePeer(t.Context(), old))

	f.store.state.state.Generation++
	requireDenied(t, f.registry.AuthorizePeer(t.Context(), current))
	f.store.state.state.Generation--
	f.store.state.node.Revoked = true
	requireDenied(t, f.registry.AuthorizePeer(t.Context(), current))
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
	cert, err := f.registry.Return(t.Context(), request)
	requireNoError(t, err)
	current := f.peer()
	verifyLeaf(t, f, cert, current)
	if current.EnrollmentGeneration != expired.EnrollmentGeneration+1 ||
		f.store.state.node.SealingKeyID != request.Seal.KeyID {
		t.Fatal("return did not rotate seal and enrollment generation")
	}
	requireDenied(t, f.registry.AuthorizePeer(t.Context(), expired))
	_, err = f.registry.Return(t.Context(), request)
	requireDenied(t, err)
}

func TestAuthenticatedSealRotationRejectsOldKeysAndChallenges(t *testing.T) {
	f := newRegistryFixture(t)
	_, peer := f.issue(t)
	generation := f.input.Scope.TrustGeneration
	first, err := f.registry.BeginRotation(t.Context(), peer, generation)
	requireNoError(t, err)
	second, err := f.registry.BeginRotation(t.Context(), peer, generation)
	requireNoError(t, err)
	mode := agentv1.SealingBindingMode_SEALING_BINDING_MODE_ROTATE
	rotation := proveSeal(t, f.binding(first, mode), f.identity, newSeal(t))
	firstID := first.ID
	key, err := f.registry.RotateSeal(t.Context(), peer, generation, firstID, rotation)
	requireNoError(t, err)
	if key != rotation.KeyID || key != f.store.state.node.SealingKeyID {
		t.Fatal("rotation did not install the verified key")
	}
	secondID := second.ID
	stale := proveSeal(t, f.binding(second, mode), f.identity, newSeal(t))
	_, err = f.registry.RotateSeal(t.Context(), peer, generation, secondID, stale)
	requireDenied(t, err)
	fresh, err := f.registry.BeginRotation(t.Context(), peer, generation)
	requireNoError(t, err)
	freshID := fresh.ID
	old := proveSeal(t, f.binding(fresh, mode), f.identity, f.seal)
	_, err = f.registry.RotateSeal(t.Context(), peer, generation, freshID, old)
	requireDenied(t, err)
}
