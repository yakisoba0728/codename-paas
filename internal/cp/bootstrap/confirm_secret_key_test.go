package bootstrap

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

func TestConfirmSecretKeyRequiresBothFingerprints(t *testing.T) {
	for _, tc := range []struct {
		name string
		keys ports.SecretKeyIDs
		want error
	}{
		{"confirmed", ports.SecretKeyIDs{Active: "new", Retired: []string{"old"}}, nil},
		{"wrong active", ports.SecretKeyIDs{Active: "unrelated", Retired: []string{"old"}}, cpipc.ErrDenied},
		{"missing retired", ports.SecretKeyIDs{Active: "new", Retired: []string{"unrelated"}}, cpipc.ErrDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			read := func(context.Context) (map[ports.SecretPurpose]ports.SecretKeyIDs, error) {
				return map[ports.SecretPurpose]ports.SecretKeyIDs{"runtime": tc.keys}, nil
			}
			if err := confirmSecretKey(t.Context(), read, "runtime", "new", "old"); !errors.Is(err, tc.want) {
				t.Fatalf("confirmation = %v, want %v", err, tc.want)
			}
		})
	}
	read := func(context.Context) (map[ports.SecretPurpose]ports.SecretKeyIDs, error) {
		return nil, cpipc.ErrUnavailable
	}
	if err := confirmSecretKey(t.Context(), read, "runtime", "new", "old"); !errors.Is(err, cpipc.ErrUnavailable) {
		t.Fatalf("offline worker confirmation = %v", err)
	}
}

func TestRotationCommandIsRouted(t *testing.T) {
	var output strings.Builder
	if Run(t.Context(), []string{"install", "rotate-secret-key", "--help"}, &output) != 2 ||
		!strings.Contains(output.String(), "--purpose") || !strings.Contains(output.String(), "--worker-uid") {
		t.Fatalf("rotation entry point missing: %s", output.String())
	}
}

func TestCompromisedConfirmationRequiresAPITransition(t *testing.T) {
	const purpose ports.SecretPurpose = "runtime"
	ids := ports.SecretKeyIDs{Active: "new", Retired: []string{"old"}, Compromised: []string{"old"}}
	read := func(context.Context) (map[ports.SecretPurpose]ports.SecretKeyIDs, error) {
		return map[ports.SecretPurpose]ports.SecretKeyIDs{purpose: ids}, nil
	}
	check := checkCompromisedTransition(read, purpose, "old", true, true)
	if err := confirmSecretKey(t.Context(), check, purpose, "new", "old"); !errors.Is(err, cpipc.ErrDenied) {
		t.Fatalf("compromised rotation confirmed before API transition: %v", err)
	}
	ids.APIConfirmed = true
	if err := confirmSecretKey(t.Context(), check, purpose, "new", "old"); err != nil {
		t.Fatal(err)
	}
	ids.Compromised = nil
	if err := confirmSecretKey(t.Context(), check, purpose, "new", "old"); !errors.Is(err, cpipc.ErrDenied) {
		t.Fatalf("normal retirement accepted as compromised: %v", err)
	}
}
