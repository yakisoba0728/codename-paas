package pki_test

import (
	"crypto/sha256"
	"testing"

	"github.com/codename-dev/codename/internal/cp/signer"
	"github.com/codename-dev/codename/internal/domain/trust"
	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
)

func TestCertificateRenewalOverlapAndRevocation(t *testing.T) {
	f := newRegistryFixture(t)
	_, old := f.issue(t)
	credential := secretvalue.New(f.input.CSR)
	defer credential.Destroy()
	_, err := f.registry.Renew(t.Context(), old, credential)
	requireDenied(t, err)
	f.clock.Advance(trust.CertificateLifetime / 2)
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
	f := newRegistryFixture(t)
	_, expired := f.issue(t)
	_, err := f.registry.BeginReturn(t.Context(), expired, f.input.Scope.TrustGeneration)
	requireDenied(t, err)
	f.clock.Advance(trust.CertificateLifetime)
	requireDenied(t, f.registry.AuthorizePeer(t.Context(), expired))
	challenge, err := f.registry.BeginReturn(t.Context(), expired, f.input.Scope.TrustGeneration)
	requireNoError(t, err)
	id, err := work.ParseID(challenge.ChallengeId)
	requireNoError(t, err)
	binding := f.binding(challenge, agentv1.SealingBindingMode_SEALING_BINDING_MODE_RETURN)
	credential := secretvalue.New(f.input.CSR)
	defer credential.Destroy()
	request := signer.ReturnRequest{
		Peer: expired, TrustGeneration: f.input.Scope.TrustGeneration, Approval: f.ref,
		CSR: credential, ChallengeID: id, Seal: proveSeal(t, binding, f.identity, f.seal),
	}
	_, err = f.registry.Return(t.Context(), request)
	requireDenied(t, err)
	request.Seal = proveSeal(t, binding, f.identity, newSeal(t))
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
	firstID, err := work.ParseID(first.ChallengeId)
	requireNoError(t, err)
	key, err := f.registry.RotateSeal(t.Context(), peer, generation, firstID, rotation)
	requireNoError(t, err)
	if key != rotation.KeyID || key != f.store.state.node.SealingKeyID {
		t.Fatal("rotation did not install the verified key")
	}
	secondID, err := work.ParseID(second.ChallengeId)
	requireNoError(t, err)
	stale := proveSeal(t, f.binding(second, mode), f.identity, newSeal(t))
	_, err = f.registry.RotateSeal(t.Context(), peer, generation, secondID, stale)
	requireDenied(t, err)
	fresh, err := f.registry.BeginRotation(t.Context(), peer, generation)
	requireNoError(t, err)
	freshID, err := work.ParseID(fresh.ChallengeId)
	requireNoError(t, err)
	old := proveSeal(t, f.binding(fresh, mode), f.identity, f.seal)
	_, err = f.registry.RotateSeal(t.Context(), peer, generation, freshID, old)
	requireDenied(t, err)
}
