package workcodec

import (
	"slices"
	"strconv"
	"strings"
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
