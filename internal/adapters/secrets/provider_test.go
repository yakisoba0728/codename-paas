package secrets

import (
	"bytes"
	"context"
	"encoding/hex"
	"testing"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/ports"
)

type materialSink func(context.Context, ports.ApprovedStepRef, ports.SealedProviderMaterial) (ports.SecretVersionRef, error)

func (sink materialSink) AcceptIssued(ctx context.Context, step ports.ApprovedStepRef, material ports.SealedProviderMaterial) (ports.SecretVersionRef, error) {
	return sink(ctx, step, material)
}

func TestSealIssuedUsesApprovedVersion(t *testing.T) {
	fixture := testStore(t, "connector")
	promotion := fixture.rows.promote
	key := ports.StepKey{OrganizationID: promotion.Scope.OrganizationID, OperationID: ports.OperationID{3},
		HolderID: ports.ID{4}, TrustGeneration: 1, Step: 1}
	step := ports.ApprovedStepRef{Key: key, Fence: ports.LeaseFence{
		Key: key, Token: 1, Attempt: 1, WorkDigest: ports.Digest{1},
	}}
	approved := ports.ApprovedProviderMaterial{Scope: promotion.Scope, Step: step, Version: promotion.Version}
	value := secretvalue.New([]byte("fixture connector value"))
	accept := materialSink(func(_ context.Context, got ports.ApprovedStepRef, material ports.SealedProviderMaterial) (ports.SecretVersionRef, error) {
		if got != step || material.Version != approved.Version || !fixture.writer.keys.CheckIssuedKey(material) {
			t.Fatal("sealed material differs from approved input")
		}
		wantError(t, value.Reveal(func([]byte) error { return nil }), secretvalue.ErrUnavailable)
		payload := Ciphertext{KeyID: hex.EncodeToString(material.Sealed.KeyID[:]), Data: material.Sealed.Ciphertext}
		opened, err := decryptStorage(fixture.worker.keys, approved.Version.Purpose, versionContext(approved.Scope, approved.Version), payload)
		wantError(t, err, nil)
		defer opened.Destroy()
		wantError(t, opened.Reveal(func(raw []byte) error {
			if !bytes.Equal(raw, []byte("fixture connector value")) {
				t.Fatal("approved ciphertext did not open to the issued value")
			}
			return nil
		}), nil)
		wrong := approved.Version
		wrong.VersionID = ports.ID{99}
		swapped, err := fixture.writer.keys.sealProviderMaterial(ports.ApprovedProviderMaterial{
			Scope: approved.Scope, Step: step, Version: wrong,
		}, opened)
		wantError(t, err, nil)
		payload.Data = swapped.Sealed.Ciphertext
		_, err = decryptStorage(fixture.worker.keys, approved.Version.Purpose, versionContext(approved.Scope, approved.Version), payload)
		wantError(t, err, ErrOpen)
		return material.Version, nil
	})
	got, err := fixture.writer.keys.SealIssued(t.Context(), approved, value, accept)
	wantError(t, err, nil)
	if got != approved.Version {
		t.Fatal("intake did not confirm the approved version")
	}
	bad := approved
	bad.Step.Fence.Key.Step++
	_, err = fixture.writer.keys.SealIssued(t.Context(), bad, secretvalue.New([]byte("fixture connector value")), accept)
	wantError(t, err, errcode.SECRET001)
}
