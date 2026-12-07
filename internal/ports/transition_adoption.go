package ports

import (
	"context"
	"errors"
	"time"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
)

type TransitionAdoptionRequest struct {
	Scope                       model.ScopeRef
	Operation, Resource, Target work.ID
}

type TransitionAdoptionEvidence struct {
	TransitionAdoptionRequest
	PreviousAgent, Agent, Session, Revision  work.ID
	Application, Placement, PreviousRevision work.ID
	Generation, Fence, Enrollment, Trust     uint64
	Sequence, Journal, RestartOrdinal        uint64
	RouteGeneration                          uint64
	ObservedAt                               time.Time
	RouteDigest, PreviousWork, Report        work.Digest
	RouteWorkloads                           work.Digest
	RouteWorkloadReports                     work.Digest `json:",omitzero"`
	RouteWorkloadAgents                      string      `json:",omitempty"`
	RouteHostname                            string      `json:",omitempty"`
	RouteGroup                               work.ID     `json:",omitzero"`
	PreviousRouteDigest                      work.Digest `json:",omitzero"`
	PreviousRouteGeneration                  uint64      `json:",omitempty"`
}

// ErrTransitionObservationPending marks a review that failed only because the
// current session has no stored report at the review floor yet. The signer
// commits the floor with the heartbeat, while the worker stores the report it
// covers from the inbox later.
var ErrTransitionObservationPending = errors.New("transition review is waiting for a stored observation at its floor")

type TransitionAdoptionReviewer func(context.Context, TransitionAdoptionRequest) (TransitionAdoptionEvidence, error)

type TransitionAdoptionConfirmation struct {
	PlanID model.PlanID
	Digest work.Digest
}

type TransitionAdoptionConfirmer func(context.Context, TransitionAdoptionConfirmation) error

// RouteTransitionCheck asks the signer to verify the current signed route history
// before the API changes the desired route generation.
type RouteTransitionCheck struct {
	Scope         model.ScopeRef
	Route         work.ID
	Generation    work.Generation
	ProfileChange bool
}

type RouteTransitionChecker func(context.Context, RouteTransitionCheck) error

// KubernetesRouteCapabilityCheck asks the signer whether the group's only
// cluster connector agreed kubernetes-gateway-route in its current session.
// The API cannot read the agreement column.
type KubernetesRouteCapabilityCheck struct {
	Scope model.ScopeRef
	Group work.ID
}

type KubernetesRouteCapabilityChecker func(context.Context, KubernetesRouteCapabilityCheck) error
