package buildkit

import (
	"errors"
	"net/netip"
	"slices"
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
		"-d 169.254.0.0/16 -j REJECT",
		"-d 172.16.0.0/12 -j REJECT",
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

func TestHostFilterRejectsRulesPrecedingTheIsolatedBuilder(t *testing.T) {
	const bridge = "cbabcdefghijklm"
	const rules = "-P INPUT ACCEPT\n-A INPUT -i cb0123456789123 -j REJECT\n-A INPUT -i " + bridge + " -j REJECT\n" +
		"-P FORWARD DROP\n-A FORWARD -i " + bridge + " -j " + bridge + "\n-A FORWARD -j DOCKER-USER\n" +
		"-N DOCKER-USER\n-A DOCKER-USER -i " + bridge + " -j " + bridge + "\n" +
		"-N " + bridge + "\n-A " + bridge + " -j REJECT\n"
	if _, err := scopedHostRules(rules, bridge); err != nil {
		t.Fatalf("independent builder rule was rejected: %v", err)
	}
	for _, chain := range []string{"INPUT", "FORWARD", "DOCKER-USER"} {
		before := "-A " + chain + " "
		changed := strings.Replace(rules, before, before+"-i "+bridge+" -j ACCEPT\n"+before, 1)
		if _, err := scopedHostRules(changed, bridge); !errors.Is(err, ErrBuild) {
			t.Fatalf("preemptive %s rule was accepted: %v", chain, err)
		}
	}
}

// TestBuildHoldsWhenAFilterLayerReadsBackChanged reads each network layer back with every rule in its place but the
// protected destination accepted instead of rejected. The build compares each layer's rules, not only their order,
// and holds the builder before it creates the build container.
func TestBuildHoldsWhenAFilterLayerReadsBackChanged(t *testing.T) {
	for _, layer := range []string{"anchor", "host"} {
		t.Run(layer, func(t *testing.T) {
			fixture := argvFixture{openedLayer: layer}
			builder, request := testBuild(t, &fixture)
			artifact, err := builder.Build(t.Context(), request)
			if !errors.Is(err, ErrIsolationHeld) || !strings.Contains(err.Error(), layer+" network policy") ||
				artifact != (Artifact{}) || slices.Contains(fixture.commands, "create") {
				t.Fatalf("build=%+v err=%v commands=%v", artifact, err, fixture.commands)
			}
		})
	}
}
