package bootstrap

import (
	"net/netip"
	"testing"
)

func TestRouteTXTRequiresIndependentPublicResolvers(t *testing.T) {
	public := netip.MustParseAddr("1.1.1.1")
	for _, tt := range []struct {
		authority, resolver netip.Addr
		allowed             bool
	}{
		{public, public, false},
		{netip.MustParseAddr("127.0.0.1"), public, false},
		{public, netip.MustParseAddr("100.100.100.200"), false},
		{netip.MustParseAddr("8.8.8.8"), public, true},
	} {
		observe, err := RouteTXT(tt.authority, tt.resolver)
		if (err == nil && observe != nil) != tt.allowed {
			t.Errorf("RouteTXT(%v, %v): %v", tt.authority, tt.resolver, err)
		}
	}
}
