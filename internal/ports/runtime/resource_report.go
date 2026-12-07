package runtime

import (
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
)

// ResourceReport identifies one resource a node observed and signed.
type ResourceReport struct {
	Agent, Session, Resource, Revision ID
	Generation                         work.Generation
	Sequence, Counter                  uint64
	ObservedAt                         time.Time
	Route                              *AppliedResource
	RouteTransition                    *RouteTransitionReport
	DockerServing                      bool
	// RouteReady marks a route report whose public probe passed.
	RouteReady bool
	// Certificate is the leaf the node's route probe verified for the route host (D-014, 2026-12-08).
	Certificate *ServingCertificate
}

type RouteTransitionReport struct {
	Group    ID
	Hostname string
	Digest   Digest
}

// SignedResourceReport preserves the signing input so the signer can verify the node signature again.
type SignedResourceReport struct {
	Observation, SigningBytes, Signature []byte
	ContentDigest                        Digest
	KeyID                                string
}
