package bootstrap

import (
	"errors"
	"testing"

	"github.com/codename-dev/codename/internal/adapters/secrets"
	"github.com/codename-dev/codename/internal/platform/clock"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
)

func TestProviderIntakeUsesSharedRecipientAgreement(t *testing.T) {
	intake := recipientMaterialIntake{agreement: &recipientAgreement{clock: clock.Real{},
		read: func() (*secrets.StorageKeyring, error) { return nil, errSecretKeyConfiguration },
	}}
	for _, test := range []struct {
		purpose ports.SecretPurpose
		code    errcode.Code
	}{
		{"connector", errcode.PLATFORM002},
		{"tailnet-join", errcode.PLATFORM002},
		{"provider-cloudflare", errcode.SECRET001},
		{"runtime", errcode.SECRET001},
	} {
		_, err := intake.AcceptIssued(t.Context(), ports.ApprovedStepRef{}, ports.SealedProviderMaterial{Version: ports.SecretVersionRef{Purpose: test.purpose}})
		if !errors.Is(err, test.code) {
			t.Errorf("purpose %s: %v", test.purpose, err)
		}
	}
}
