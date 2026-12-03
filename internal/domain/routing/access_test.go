package routing

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/codename-dev/codename/internal/platform/errcode"
)

func TestManagementProfiles(t *testing.T) {
	loopback := netip.MustParseAddrPort("127.0.0.1:7400")
	public := AccessConfig{
		Profile: AccessPublic, OriginHost: "manage.example.test", PublicOptIn: true,
		AdminMFAConfigured: true, LoginRateLimitEnabled: true,
	}
	tailscale := AccessConfig{Profile: AccessTailscale, OriginHost: "manage.example.ts.net"}
	tests := []struct {
		name     string
		config   AccessConfig
		frontend string
		origin   netip.AddrPort
		path     IngressPath
		url      string
		ports    int
	}{
		{"default", AccessConfig{}, "", loopback, Local, "http://127.0.0.1:7400", 0},
		{"lan", AccessConfig{Profile: AccessLAN, OriginTLS: true}, "", netip.MustParseAddrPort("10.0.0.4:7400"),
			PrivateLAN, "https://10.0.0.4:7400", 0},
		{"tailscale IPv4", tailscale, "100.64.0.7:443", loopback, Tailnet, "https://manage.example.ts.net", 0},
		{"tailscale IPv6", tailscale, "[fd7a:115c:a1e0::1]:443", loopback, Tailnet, "https://manage.example.ts.net", 0},
		{"opt-in", public, "8.8.4.4:443", loopback, DirectEdge, "https://manage.example.test", 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			frontend, _ := netip.ParseAddrPort(tc.frontend)
			got, err := CheckAccess(tc.config, frontend, tc.origin)
			if err != nil || got.Ingress != tc.path || got.ManagementOrigin != tc.url ||
				got.PublicExposure != (tc.ports > 0) || len(got.PublicManagementPorts) != tc.ports ||
				got.AdminMFAConfigured != tc.config.AdminMFAConfigured || got.LoginRateLimitEnabled != tc.config.LoginRateLimitEnabled {
				t.Fatalf("관리 진입 증거=%+v, 오류=%v", got, err)
			}
		})
	}
}

func TestManagementRejectsUnsafeListeners(t *testing.T) {
	loopback := netip.MustParseAddrPort("[::1]:7400")
	public := AccessConfig{
		Profile: AccessPublic, OriginHost: "manage.example.test", PublicOptIn: true,
		AdminMFAConfigured: true, LoginRateLimitEnabled: true,
	}
	controls := []func(*AccessConfig){
		func(c *AccessConfig) { c.PublicOptIn = false },
		func(c *AccessConfig) { c.AdminMFAConfigured = false },
		func(c *AccessConfig) { c.LoginRateLimitEnabled = false },
	}
	for _, remove := range controls {
		config := public
		remove(&config)
		denyAccess(t, config, netip.MustParseAddrPort("8.8.4.4:443"), loopback)
	}
	tailscale := AccessConfig{Profile: AccessTailscale, OriginHost: "manage.example.ts.net"}
	for _, bad := range []string{"0.0.0.0:443", "8.8.4.4:443", "100.100.100.200:443", "100.64.0.7:80", "[::ffff:100.64.0.7]:443"} {
		denyAccess(t, tailscale, netip.MustParseAddrPort(bad), loopback)
	}
	for _, bad := range []string{"0.0.0.0:7400", "[::]:7400", "10.0.0.4:7400", "8.8.4.4:7400"} {
		denyAccess(t, AccessConfig{}, netip.AddrPort{}, netip.MustParseAddrPort(bad))
	}
	denyAccess(t, AccessConfig{Profile: AccessLAN, OriginTLS: true}, netip.AddrPort{}, netip.MustParseAddrPort("8.8.4.4:7400"))
	denyAccess(t, public, netip.MustParseAddrPort("8.8.4.4:443"), netip.MustParseAddrPort("0.0.0.0:7400"))
}

func denyAccess(t *testing.T, config AccessConfig, frontend, origin netip.AddrPort) {
	t.Helper()
	if _, err := CheckAccess(config, frontend, origin); !errors.Is(err, errcode.REQ006) {
		t.Fatalf("금지된 관리 접속 수락, 오류=%v", err)
	}
}
