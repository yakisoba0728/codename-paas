package workcodec

import (
	"slices"
	"strconv"
	"strings"

	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/work"
)

type Compatibility struct {
	Version                              string
	MinProtocol, Protocol, JournalSchema uint32
	Capabilities                         []string
}

func (c Compatibility) Apply(hello *Hello) {
	hello.AgentVersion, hello.MinProtocolVersion, hello.ProtocolVersion = c.Version, c.MinProtocol, c.Protocol
	hello.JournalSchemaVersion, hello.Capabilities = c.JournalSchema, slices.Clone(c.Capabilities)
}

func (c Compatibility) Negotiate(h *Hello) (uint32, []string, bool) {
	version := min(c.Protocol, h.ProtocolVersion)
	if version == 0 || c.MinProtocol == 0 || h.MinProtocolVersion == 0 ||
		version < max(c.MinProtocol, h.MinProtocolVersion) || c.JournalSchema == 0 || c.JournalSchema != h.JournalSchemaVersion ||
		!compatibleMinor(c.Version, h.AgentVersion) {
		return 0, nil, false
	}
	var capabilities []string
	for _, capability := range c.Capabilities {
		if slices.Contains(h.Capabilities, capability) {
			capabilities = append(capabilities, capability)
		}
	}
	return version, capabilities, true
}

func compatibleMinor(a, b string) bool {
	majorA, minorA, okA := productVersion(a)
	majorB, minorB, okB := productVersion(b)
	return okA && okB && majorA == majorB && max(minorA, minorB)-min(minorA, minorB) <= 1
}

func productVersion(s string) (uint64, uint64, bool) {
	if _, ok := strings.CutPrefix(s, "v"); ok {
		s = s[1:]
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return 0, 0, false
	}
	major, errMajor := strconv.ParseUint(parts[0], 10, 32)
	minor, errMinor := strconv.ParseUint(parts[1], 10, 32)
	_, errPatch := strconv.ParseUint(parts[2], 10, 32)
	return major, minor, errMajor == nil && errMinor == nil && errPatch == nil
}

func AllowsRestartInput(envelope *SignedEnvelope, capabilities []string) bool {
	input := envelope.GetInput()
	ensure := input.GetEnsureRevision()
	return (ensure.GetRestartOrdinal() == 0 && input.GetRetireRevision().GetRestartOrdinal() == 0 &&
		ensure.GetKubernetesStage() != agentv1.KubernetesRevisionStage_KUBERNETES_REVISION_STAGE_RESTART) ||
		slices.Contains(capabilities, work.CapabilityRestart)
}

type ActionRequirement struct {
	Version    string
	Capability string
}

func (r ActionRequirement) Allows(version string, capabilities []string) bool {
	major, minor, ok := productVersion(version)
	minMajor, minMinor, valid := productVersion(r.Version)
	return ok && valid && major == minMajor && minor >= minMinor &&
		(r.Capability == "" || slices.Contains(capabilities, r.Capability))
}

// HeldRetryRequirement registers the product minor that supports replaying an
// unresolved stage. Ordinary dispatch retains its existing requirements.
func HeldRetryRequirement(action work.ActionKind) (ActionRequirement, bool) {
	switch action {
	case work.ActionEnsureRevision, work.ActionSetReplicas, work.ActionRetireRevision:
		return ActionRequirement{Version: HeldRetryWorkloadVersion}, true
	case work.ActionApplyRoute:
		return ActionRequirement{Version: HeldRetryEdgeVersion, Capability: EdgeRouteCapability}, true
	case work.ActionEnsureVolume, work.ActionRunBuild, work.ActionDeliverSecret, work.ActionApplyAgentUpgrade,
		work.ActionEnsureTunnelConnector, work.ActionRetireTunnelConnector:
		return ActionRequirement{}, false
	default:
		return ActionRequirement{}, false
	}
}

const (
	HeldRetryWorkloadVersion = "0.2.0"
	HeldRetryEdgeVersion     = "0.4.0"
)
