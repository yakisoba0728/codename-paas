package workcodec

import (
	"slices"
	"testing"

	"github.com/codename-dev/codename/internal/platform/work"
)

func TestCompatibilityNegotiatesOnlyOverlappingProtocolsAndCapabilities(t *testing.T) {
	local := Compatibility{
		Version:       "v1.5.0",
		MinProtocol:   2,
		Protocol:      4,
		JournalSchema: 7,
		Capabilities:  []string{"observe", "deploy"},
	}
	for _, tc := range []struct {
		name   string
		change func(*Hello)
		want   uint32
	}{
		{"adjacent minor and inclusive protocol floor", func(h *Hello) { h.AgentVersion, h.ProtocolVersion = "1.4.9", 2 }, 2},
		{"peer protocol higher than local", func(h *Hello) { h.ProtocolVersion = 5 }, 4},
		{"peer below local floor", func(h *Hello) { h.ProtocolVersion, h.MinProtocolVersion = 1, 1 }, 0},
		{"peer floor exceeds local protocol", func(h *Hello) { h.ProtocolVersion, h.MinProtocolVersion = 6, 5 }, 0},
		{"missing peer floor", func(h *Hello) { h.MinProtocolVersion = 0 }, 0},
		{"missing peer protocol", func(h *Hello) { h.ProtocolVersion = 0 }, 0},
		{"different journal schema", func(h *Hello) { h.JournalSchemaVersion++ }, 0},
		{"major mismatch", func(h *Hello) { h.AgentVersion = "2.5.0" }, 0},
		{"nonadjacent minor", func(h *Hello) { h.AgentVersion = "1.3.9" }, 0},
		{"invalid patch", func(h *Hello) { h.AgentVersion = "1.5.invalid" }, 0},
		{"out of range", func(h *Hello) { h.AgentVersion = "1.5.4294967296" }, 0},
		{"missing version part", func(h *Hello) { h.AgentVersion = "1.5" }, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var h Hello
			local.Apply(&h)
			h.Capabilities = []string{"deploy", "unknown"}
			tc.change(&h)
			version, capabilities, ok := local.Negotiate(&h)
			var wantCapabilities []string
			if tc.want != 0 {
				wantCapabilities = []string{"deploy"}
			}
			if version != tc.want || ok != (tc.want != 0) || !slices.Equal(capabilities, wantCapabilities) {
				t.Fatalf("negotiation = (%d, %v, %t), want protocol %d and capabilities %v", version, capabilities, ok, tc.want, wantCapabilities)
			}
		})
	}
}

func TestActionRequirementNeedsCapabilityAndMinimumProductVersion(t *testing.T) {
	required := ActionRequirement{Version: "1.5.0", Capability: "deploy"}
	for _, tc := range []struct {
		version      string
		capabilities []string
		want         bool
	}{
		{"1.5.0", []string{"deploy"}, true},
		{"v1.6.0", []string{"deploy", "observe"}, true},
		{"1.4.99", []string{"deploy"}, false},
		{"2.5.0", []string{"deploy"}, false},
		{"1.5.0", []string{"observe"}, false},
	} {
		if got := required.Allows(tc.version, tc.capabilities); got != tc.want {
			t.Errorf("Allows(%q, %v) = %v, want %v", tc.version, tc.capabilities, got, tc.want)
		}
	}
}

func TestHeldRetryRequiresNewProductMinor(t *testing.T) {
	for _, tc := range []struct {
		action         work.ActionKind
		old, supported string
		capabilities   []string
	}{
		{work.ActionEnsureRevision, "0.1.9", "0.2.0", nil},
		{work.ActionSetReplicas, "0.1.9", "0.2.0", nil},
		{work.ActionRetireRevision, "0.1.9", "0.2.0", nil},
		{work.ActionApplyRoute, "0.3.9", "0.4.0", []string{EdgeRouteCapability}},
	} {
		requirement, ok := HeldRetryRequirement(tc.action)
		if !ok || requirement.Allows(tc.old, tc.capabilities) || !requirement.Allows(tc.supported, tc.capabilities) {
			t.Errorf("held retry requirement for %d = %+v", tc.action, requirement)
		}
	}
}
