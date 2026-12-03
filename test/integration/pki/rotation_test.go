package pki_test

import (
	"crypto/ecdh"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/domain/trust"
	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

const rotationMode = agentv1.SealingBindingMode_SEALING_BINDING_MODE_ROTATE

func approveRotation(f *registryFixture, key *ecdh.PrivateKey, slot work.ID) trust.RotationApproval {
	now := f.clock.Now()
	keyID := sha256.Sum256(key.PublicKey().Bytes())
	approval := trust.RotationApproval{
		Writer: trust.API, SlotID: slot, Approver: f.approval.Approver, KeyID: keyID,
		Intent:    trust.RotationIntent(slot, f.store.state.node, keyID),
		MFA:       ports.StepUpReceipt{ChallengeID: ports.ChallengeID(slot), ConsumedAt: now},
		ExpiresAt: now.Add(90 * time.Second),
	}
	f.store.state.rotationApproval = approval
	return approval
}

func rotate(t *testing.T, f *registryFixture, key *ecdh.PrivateKey) {
	t.Helper()
	slot := identifier(80)
	approveRotation(f, key, slot)
	peer, generation := f.peer(), f.input.Scope.TrustGeneration
	challenge, err := f.registry.BeginRotation(t.Context(), peer, generation, slot)
	requireNoError(t, err)
	proof := proveSeal(t, f.binding(challenge, rotationMode), f.identity, key)
	_, err = f.registry.RotateSeal(t.Context(), peer, generation, challenge.ID, proof)
	requireNoError(t, err)
}

func TestR2VRotationResultLossReplayGetsSameKey(t *testing.T) {
	f := newRegistryFixture(t)
	_, peer := f.issue(t)
	generation := f.input.Scope.TrustGeneration
	key, slot := newSeal(t), identifier(81)
	approveRotation(f, key, slot)
	challenge, err := f.registry.BeginRotation(t.Context(), peer, generation, slot)
	requireNoError(t, err)
	other, err := f.registry.BeginRotation(t.Context(), peer, generation, slot)
	requireNoError(t, err)
	proof := proveSeal(t, f.binding(challenge, rotationMode), f.identity, key)
	f.store.commitError = errCommit
	rolledBack, err := f.registry.RotateSeal(t.Context(), peer, generation, challenge.ID, proof)
	if !errors.Is(err, errCommit) || rolledBack != (work.Digest{}) || f.store.state.rotationApproval.Consumed ||
		f.store.state.challenges[challenge.ID].Consumed || f.store.state.node.SealingKeyID == proof.KeyID {
		t.Fatal("failed commit modified rotation state or returned a result")
	}
	f.store.commitError = nil
	result, err := f.registry.RotateSeal(t.Context(), peer, generation, challenge.ID, proof)
	requireNoError(t, err)
	if result != proof.KeyID || result != f.store.state.node.SealingKeyID || !f.store.state.rotationApproval.Consumed {
		t.Fatal("rotation did not install the key and consume approval")
	}
	_, err = f.registry.BeginRotation(t.Context(), peer, generation, slot)
	requireDenied(t, err)
	_, err = f.registry.RotateSeal(t.Context(), peer, generation, other.ID, proveSeal(t, f.binding(other, rotationMode), f.identity, key))
	requireDenied(t, err)
	f.clock.Advance(2 * trust.ChallengeLifetime)
	replay, err := f.registry.RotateSeal(t.Context(), peer, generation, challenge.ID, proof)
	requireNoError(t, err)
	if replay != result || f.store.state.node.SealingKeyID != result {
		t.Fatal("rotation retry changed the recorded result")
	}
	wrongKey := proveSeal(t, f.binding(challenge, rotationMode), f.identity, newSeal(t))
	_, err = f.registry.RotateSeal(t.Context(), peer, generation, challenge.ID, wrongKey)
	requireDenied(t, err)
	rotate(t, f, newSeal(t))
	_, err = f.registry.RotateSeal(t.Context(), peer, generation, challenge.ID, proof)
	requireDenied(t, err)
}

func TestRotationRequiresAnUnusedKey(t *testing.T) {
	f := newRegistryFixture(t)
	_, peer := f.issue(t)
	rotate(t, f, newSeal(t))

	slot := identifier(84)
	approveRotation(f, f.seal, slot)
	generation := f.input.Scope.TrustGeneration
	challenge, err := f.registry.BeginRotation(t.Context(), peer, generation, slot)
	requireNoError(t, err)
	proof := proveSeal(t, f.binding(challenge, rotationMode), f.identity, f.seal)
	_, err = f.registry.RotateSeal(t.Context(), peer, generation, challenge.ID, proof)
	requireDenied(t, err)
	if f.store.state.rotationApproval.Consumed || f.store.state.node.SealingKeyID == proof.KeyID {
		t.Fatal("a retired seal was restored or its approval consumed")
	}
}

func TestR2VRotationWithoutOperatorApprovalDenied(t *testing.T) {
	f := newRegistryFixture(t)
	_, peer := f.issue(t)
	generation := f.input.Scope.TrustGeneration
	key, slot := newSeal(t), identifier(81)
	_, err := f.registry.BeginRotation(t.Context(), peer, generation, slot)
	requireDenied(t, err)
	approval := approveRotation(f, key, slot)
	challenge, err := f.registry.BeginRotation(t.Context(), peer, generation, slot)
	requireNoError(t, err)
	proof := proveSeal(t, f.binding(challenge, rotationMode), f.identity, key)

	for _, test := range []struct {
		name   string
		change func(*trust.RotationApproval)
	}{
		{"missing approval", func(a *trust.RotationApproval) { *a = trust.RotationApproval{} }},
		{"missing MFA", func(a *trust.RotationApproval) { a.MFA = ports.StepUpReceipt{} }},
		{"reused approval", func(a *trust.RotationApproval) { a.Consumed = true }},
		{"expired approval", func(a *trust.RotationApproval) { a.ExpiresAt = f.clock.Now() }},
		{"different action", func(a *trust.RotationApproval) { a.Intent.Action = "approveEnrollment" }},
		{"different node", func(a *trust.RotationApproval) {
			node := f.store.state.node
			node.AgentID = identifier(82)
			a.Intent = trust.RotationIntent(slot, node, a.KeyID)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			f.store.state.rotationApproval = approval
			test.change(&f.store.state.rotationApproval)
			_, err := f.registry.BeginRotation(t.Context(), peer, generation, slot)
			requireDenied(t, err)
			_, err = f.registry.RotateSeal(t.Context(), peer, generation, challenge.ID, proof)
			requireDenied(t, err)
		})
	}
	f.store.state.rotationApproval = approval
	f.store.state.rotationApproval.MFA.ChallengeID = ports.ChallengeID(identifier(83))
	_, err = f.registry.RotateSeal(t.Context(), peer, generation, challenge.ID, proof)
	requireDenied(t, err)
	f.store.state.rotationApproval = approval
	f.clock.Advance(trust.ChallengeLifetime)
	_, err = f.registry.RotateSeal(t.Context(), peer, generation, challenge.ID, proof)
	requireDenied(t, err)
	if f.store.state.node.SealingKeyID == proof.KeyID || f.store.state.challenges[challenge.ID].Consumed {
		t.Fatal("a denied rotation modified the current binding")
	}
}
