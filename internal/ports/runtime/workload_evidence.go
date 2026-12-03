package runtime

import (
	"net/netip"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
)

// WorkloadEvidence binds a readiness observation to journaled, issued work.
type WorkloadEvidence struct {
	Agent, Session, Operation, Resource, Revision ID
	Step                                          work.StepNumber
	WorkDigest, ImageDigest, Digest               Digest
	Generation                                    work.Generation
	Sequence, Counter, RestartOrdinal             uint64
	ObservedAt                                    time.Time
	// Uplink is the private data-path endpoint the node probed for readiness.
	Uplink netip.AddrPort
}
