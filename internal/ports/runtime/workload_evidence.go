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
	Ready, Connector                              bool
	// Uplink is the private data-path endpoint the node probed for readiness.
	Uplink netip.AddrPort
}

// CandidateWork names the settled work that prepared a candidate.
type CandidateWork struct {
	Resource work.ResourceRef
	Applied  AppliedResource
}

// CandidateObservation reports the readiness of one prepared Deployment.
type CandidateObservation struct {
	Revision        ID
	Image, Instance Digest
	Ready           bool
	ObservedAt      time.Time
}
