package bootstrap

import (
	"context"
	"crypto/tls"
	"errors"
	"testing"
)

func TestGitHubListenerBoundary(t *testing.T) {
	for _, tc := range []struct {
		name, profile, origin, webhook, termination string
		tls, allowed                                bool
	}{
		{"public separate loopback", "public", "https://manage.example", "127.0.0.1:8444", "edge", false, true},
		{"local", "local", "http://localhost:8443", "127.0.0.1:8444", "local", false, false},
		{"lan", "lan", "https://manage.example", "127.0.0.1:8444", "local", false, false},
		{"cleartext wildcard", "public", "https://manage.example", "0.0.0.0:8444", "edge", false, false},
		{"shared management", "public", "https://manage.example", "127.0.0.1:8443", "edge", true, false},
		{"separate TLS", "public", "https://manage.example", "0.0.0.0:8444", "edge", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := APIConfig{ManagementAddress: "127.0.0.1:8443", ManagementOrigin: tc.origin, AccessProfile: tc.profile,
				TLSTermination: tc.termination, IsolationProfile: "standard", WebhookAddress: tc.webhook}
			if tc.tls {
				c.WebhookTLS = &tls.Config{MinVersion: tls.VersionTLS13}
			}
			if err := c.validate(); (err == nil) != tc.allowed {
				t.Fatalf("validate returned %v, allowed %v", err, tc.allowed)
			}
		})
	}
}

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
