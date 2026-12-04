package secrets

import (
	"bytes"
	"crypto/ecdh"
	"crypto/sha256"
	"testing"

	"filippo.io/age"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func TestRegistryPullCredentialLifetime(t *testing.T) {
	s := testStore(t, "registry-pull")
	value := secretvalue.New([]byte("fixture:pull-secret"))
	defer value.Destroy()
	intent := ports.SecretStageIntent{Plan: s.rows.intent.Plan, Stage: s.rows.intent.Value, Version: s.rows.promote.Version}
	intent.Plan.Scope.ProjectID, intent.Plan.Scope.EnvironmentID = work.ID{}, work.ID{}
	sealed := checked(SealApprovedVersionStage(s.writer.keys, s.writer.mac, intent, value))

	var borrowed secretvalue.Value
	var snapshot []byte
	use := func(opened secretvalue.Value) error {
		borrowed = opened
		return opened.Reveal(func(raw []byte) error {
			snapshot = raw
			if !bytes.Equal(raw, []byte("fixture:pull-secret")) {
				t.Error("unexpected credential bytes at the approved sink")
			}
			return ErrSink
		})
	}
	scope := intent.Plan.Scope
	wantError(t, s.worker.keys.WithRegistryPull(scope, intent.Version, sealed.Payload, use), ErrSink)
	wantError(t, borrowed.Reveal(func([]byte) error { return nil }), secretvalue.ErrUnavailable)
	if len(snapshot) == 0 || len(bytes.Trim(snapshot, "\x00")) != 0 {
		t.Fatal("credential snapshot was not cleared")
	}
	wantError(t, s.writer.keys.WithRegistryPull(scope, intent.Version, sealed.Payload, use), ErrOpen)
	scope.OrganizationID = work.ID{99}
	wantError(t, s.worker.keys.WithRegistryPull(scope, intent.Version, sealed.Payload, use), ErrOpen)
}

func TestRegistryPullSealsForTheApprovedNodeAndBinding(t *testing.T) {
	s := testStore(t, "registry-pull")
	scope, ref := s.rows.promote.Scope, s.rows.promote.Version
	plaintext := []byte("fixture:registry-credential")
	stored := checked(encryptStorage(s.writer.keys, ref.Purpose, versionContext(scope, ref), plaintext))
	// This identity encodes the synthetic scalar used by the registered X25519 key fixture.
	var scalar [32]byte
	for i := range scalar {
		scalar[i] = byte(i)
	}
	identity := checked(age.ParseX25519Identity("AGE-SECRET-KEY-1QQQSYQCYQ5RQWZQFPG9SCRGWPUGPZYSNZS23V9CCRYDPK8QARC0SWRYDWG"))
	public := [32]byte(checked(ecdh.X25519().NewPrivateKey(scalar[:])).PublicKey().Bytes())
	keyID := sha256.Sum256(public[:])
	binding := []byte("fixture:approved-registry-pull")
	sealed := checked(SealRegistryPull(s.worker.keys, scope, ref, ports.StorageCiphertext(stored), public, keyID, binding))
	opened := checked(open(identity, binding, sealed))
	defer opened.Destroy()
	wantError(t, opened.Reveal(func(raw []byte) error {
		if !bytes.Equal(raw, plaintext) {
			t.Fatal("the approved node did not receive the stored credential")
		}
		return nil
	}), nil)
	_, err := open(identity, []byte("fixture:different-approved-pull"), sealed)
	wantError(t, err, ErrOpen)
	_, err = SealRegistryPull(s.worker.keys, scope, ref, ports.StorageCiphertext(stored), public, work.Digest{1}, binding)
	wantError(t, err, ErrSink)
	scope.OrganizationID = work.ID{99}
	_, err = SealRegistryPull(s.worker.keys, scope, ref, ports.StorageCiphertext(stored), public, keyID, binding)
	wantError(t, err, ErrOpen)
	ref.Purpose = "registry-push"
	_, err = SealRegistryPull(s.worker.keys, scope, ref, ports.StorageCiphertext(stored), public, keyID, binding)
	wantError(t, err, ErrBinding)
}
