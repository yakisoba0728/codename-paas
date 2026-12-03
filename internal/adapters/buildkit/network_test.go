package buildkit

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
)

func TestEgressRules(t *testing.T) {
	config := EgressConfig{
		DNS:               netip.MustParseAddr("1.1.1.1"),
		Protected:         []netip.Prefix{netip.MustParsePrefix("10.2.3.0/24")},
		PrivateRegistries: []netip.AddrPort{netip.MustParseAddrPort("10.2.3.4:443"), netip.MustParseAddrPort("172.16.0.1:5000")},
	}
	filter, err := config.rules()
	if err != nil {
		t.Fatal(err)
	}
	rules := []string{
		":OUTPUT DROP [0:0]",
		"-d 10.2.3.0/24 -j REJECT",
		"-d 10.2.3.4/32 -p tcp --dport 443 -j ACCEPT",
		"-d 172.16.0.1/32 -p tcp --dport 5000 -j ACCEPT",
		"-d 172.16.0.0/12 -j REJECT",
		"-d 169.254.0.0/16 -j REJECT",
		"--dst-type UNICAST -j ACCEPT",
	}
	last := -1
	for _, rule := range rules {
		at := strings.Index(filter, rule)
		if at <= last {
			t.Fatalf("unexpected placement for %s", rule)
		}
		last = at
	}
}

func TestEgressRejectsInvalidConfiguration(t *testing.T) {
	for _, config := range []EgressConfig{
		{},
		{DNS: netip.MustParseAddr("192.168.1.1"), Protected: []netip.Prefix{netip.MustParsePrefix("1.0.0.1/32")}},
		{DNS: netip.MustParseAddr("1.1.1.1"), Protected: []netip.Prefix{netip.MustParsePrefix("1.1.1.1/32")}},
		{DNS: netip.MustParseAddr("1.1.1.1"), Protected: []netip.Prefix{netip.MustParsePrefix("fd00::/8")}},
		{
			DNS:               netip.MustParseAddr("1.1.1.1"),
			Protected:         []netip.Prefix{netip.MustParsePrefix("1.0.0.1/32")},
			PrivateRegistries: []netip.AddrPort{netip.MustParseAddrPort("169.254.169.254:80")},
		},
	} {
		if rules, err := config.rules(); rules != "" || !errors.Is(err, ErrInput) {
			t.Fatalf("accepted invalid network policy: %+v", config)
		}
	}
}
