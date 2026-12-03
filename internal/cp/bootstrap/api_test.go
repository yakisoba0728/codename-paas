package bootstrap

import (
	"context"
	"errors"
	"testing"
)

func TestAPIConfigKeepsDefaultManagementPrivate(t *testing.T) {
	tests := []struct {
		name, addr, origin, profile, termination string
		allowed                                  bool
	}{
		{"local cleartext", "127.0.0.1:8443", "http://localhost:8443", "local", "local", true},
		{"local on all interfaces", "0.0.0.0:8443", "http://localhost:8443", "local", "local", false},
		{"public proxy backend", "127.0.0.1:8443", "https://manage.example", "public", "edge", true},
		{"public proxy backend exposed", "0.0.0.0:8443", "https://manage.example", "public", "edge", false},
		{"LAN address is public", "192.0.2.1:8443", "https://manage.example", "lan", "local", false},
		{"tailnet proxy backend", "127.0.0.1:8443", "https://manage.example", "tailscale", "tailscale", true},
		{"tailnet with unrelated termination", "127.0.0.1:8443", "https://manage.example", "tailscale", "edge", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := APIConfig{ManagementAddress: tt.addr, ManagementOrigin: tt.origin, AccessProfile: tt.profile,
				TLSTermination: tt.termination, IsolationProfile: "standard"}
			if err := config.validate(); (err == nil) != tt.allowed {
				t.Fatalf("validate returned %v, allowed %v", err, tt.allowed)
			}
		})
	}
}

func TestPublicManagementRequiresOnboardingAndProtection(t *testing.T) {
	for _, state := range []AccessState{
		{Ready: false, AdminMFAConfigured: true, LoginRateLimitEnabled: true},
		{Ready: true, AdminMFAConfigured: false, LoginRateLimitEnabled: true},
		{Ready: true, AdminMFAConfigured: true, LoginRateLimitEnabled: false},
	} {
		if err := checkPublicReady(t.Context(), func(_ context.Context) (AccessState, error) {
			return state, nil
		}); err == nil {
			t.Errorf("public listener accepted unprotected state %+v", state)
		}
	}
	backend := errors.New("state source unavailable")
	if err := checkPublicReady(t.Context(), func(_ context.Context) (AccessState, error) {
		return AccessState{}, backend
	}); !errors.Is(err, backend) {
		t.Fatalf("expected state source failure, got %v", err)
	}
}
