package signer

import (
	"crypto/ed25519"
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/domain/trust"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/workcodec"
)

func TestHeldRetryProofOnlyAuthorizesItsSuccessor(t *testing.T) {
	now := time.Unix(10_000, 0)
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	var public [32]byte
	copy(public[:], key.Public().(ed25519.PublicKey))
	input := restartInput(t, 1)
	old, err := workcodec.PrepareSignerEnvelope(workcodec.SignerEnvelope{
		InstallationID: work.ID{1}, OrganizationID: work.ID{2}, ProjectID: work.ID{3},
		EnvironmentID: work.ID{4}, ResourceID: work.ID{5}, Role: work.RoleWorkload,
		Scope: work.ScopeEnvironment, IssuedAt: now.Add(-time.Minute), Input: input,
		WorkAuthorization: workcodec.WorkAuthorization{
			WorkAttempt: workcodec.WorkAttempt{
				OperationID: work.ID{6}, AgentID: work.ID{7}, TargetID: work.ID{8},
				Step: 1, Attempt: 1, Sequence: 1, TrustGeneration: 1, EnrollmentGeneration: 1,
				ResourceGeneration: 1, ResourceFence: 1, LeaseFence: 1,
			},
			InputDigest: input.Digest, PolicyGeneration: 1, KeyID: "work-key", ExpiresAt: now.Add(-35 * time.Second),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	latest := signedAttempt(t, &old, key)
	next := old
	next.Attempt, next.Sequence, next.LeaseFence = 2, 2, 2
	next.IssuedAt, next.ExpiresAt = now, now.Add(20*time.Second)
	proof := HeldRetryProof{
		Plan: work.ID{10}, Resolution: work.ID{11}, Org: old.OrganizationID, Parent: old.OperationID,
		Step: old.Step, Digest: old.WorkDigest, PriorAttempt: 1, Applied: true, Human: true, Retry: true,
	}
	verify := func(t *testing.T, prior ports.SignedEnvelope, proposed workcodec.SignerEnvelope, candidate HeldRetryProof, at time.Time, want error) {
		t.Helper()
		cached, err := checkAttempts(&proposed, Attempts{Latest: prior, HeldRetry: candidate}, trust.Identity{}, public, at)
		if cached || !errors.Is(err, want) {
			t.Fatalf("cached=%t, error=%v, want %v", cached, err, want)
		}
	}
	verify(t, latest, next, HeldRetryProof{}, now, trust.ErrDenied)
	verify(t, latest, next, proof, now.Add(-time.Nanosecond), trust.ErrDenied)
	verify(t, latest, next, proof, now.Add(time.Nanosecond), nil)
	for _, alter := range []func(*HeldRetryProof){
		func(p *HeldRetryProof) { p.Applied = false },
		func(p *HeldRetryProof) { p.Human = false },
		func(p *HeldRetryProof) { p.Retry = false },
		func(p *HeldRetryProof) { p.Parent = work.ID{12} },
		func(p *HeldRetryProof) { p.Step++ },
		func(p *HeldRetryProof) { p.Digest[0]++ },
	} {
		changed := proof
		alter(&changed)
		verify(t, latest, next, changed, now, trust.ErrDenied)
	}
	next.IssuedAt, next.ExpiresAt = old.IssuedAt, old.ExpiresAt
	second := signedAttempt(t, &next, key)
	next.Attempt, next.Sequence, next.LeaseFence = 3, 3, 3
	verify(t, second, next, proof, now, trust.ErrDenied)
}

func signedAttempt(t *testing.T, envelope *workcodec.SignerEnvelope, key ed25519.PrivateKey) ports.SignedEnvelope {
	t.Helper()
	nonce := [32]byte{42}
	raw, err := envelope.SigningInput(nonce)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := envelope.EncodeSigned(nonce, ed25519.Sign(key, raw))
	if err != nil {
		t.Fatal(err)
	}
	return ports.SignedEnvelope(ports.NewWirePayload(signed))
}
