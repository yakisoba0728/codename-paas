package ports

import (
	"context"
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

type TransitionAdoptionReviewer func(context.Context, TransitionAdoptionRequest) (TransitionAdoptionEvidence, error)

type TransitionAdoptionConfirmation struct {
	PlanID model.PlanID
	Digest work.Digest
}

type TransitionAdoptionConfirmer func(context.Context, TransitionAdoptionConfirmation) error
