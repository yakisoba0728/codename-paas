package cpipc

import (
	"context"

	"github.com/codename-dev/codename/internal/ports"
)

const (
	transitionReviewPath     = "/v1/transitions/review"
	routeTransitionCheckPath = "/v1/transitions/check-route"
	transitionConfirmPath    = "/v1/transitions/confirm"
	heldRetryAgentPath       = "/v1/transitions/check-retry-agent"
	kubernetesRouteCheckPath = "/v1/transitions/check-kubernetes-route"

	// transitionObservationPending stays inside this IPC: the API maps it to E-RUN-002.
	transitionObservationPending = "transition-observation-pending"
)

func StartTransitionReview(ctx context.Context, endpoint Endpoint, review ports.TransitionAdoptionReviewer,
	confirm ports.TransitionAdoptionConfirmer, check ports.RouteTransitionChecker, retry ports.HeldRetryAgentChecker,
	kubernetes ports.KubernetesRouteCapabilityChecker) (*Server, error) {
	if review == nil || confirm == nil || check == nil || retry == nil || kubernetes == nil {
		return nil, ErrConfig
	}
	return serve(ctx, endpoint, map[string]handler{
		transitionReviewPath: procedure(review),
		heldRetryAgentPath:   procedure(retry),
		routeTransitionCheckPath: procedure(func(ctx context.Context, req ports.RouteTransitionCheck) (struct{}, error) {
			return struct{}{}, check(ctx, req)
		}),
		transitionConfirmPath: procedure(func(ctx context.Context, req ports.TransitionAdoptionConfirmation) (struct{}, error) {
			return struct{}{}, confirm(ctx, req)
		}),
		kubernetesRouteCheckPath: procedure(func(ctx context.Context, req ports.KubernetesRouteCapabilityCheck) (struct{}, error) {
			return struct{}{}, kubernetes(ctx, req)
		}),
	})
}

func NewTransitionReviewer(endpoint Endpoint) ports.TransitionAdoptionReviewer {
	return func(ctx context.Context, request ports.TransitionAdoptionRequest) (ports.TransitionAdoptionEvidence, error) {
		return call[ports.TransitionAdoptionRequest, ports.TransitionAdoptionEvidence](ctx, endpoint, transitionReviewPath, request)
	}
}

func NewTransitionConfirmer(endpoint Endpoint) ports.TransitionAdoptionConfirmer {
	return func(ctx context.Context, request ports.TransitionAdoptionConfirmation) error {
		_, err := call[ports.TransitionAdoptionConfirmation, struct{}](ctx, endpoint, transitionConfirmPath, request)
		return err
	}
}

func NewRouteTransitionChecker(endpoint Endpoint) ports.RouteTransitionChecker {
	return func(ctx context.Context, request ports.RouteTransitionCheck) error {
		_, err := call[ports.RouteTransitionCheck, struct{}](ctx, endpoint, routeTransitionCheckPath, request)
		return err
	}
}

func NewHeldRetryAgentChecker(endpoint Endpoint) ports.HeldRetryAgentChecker {
	return func(ctx context.Context, request ports.HeldRetryAgentRequest) (bool, error) {
		return call[ports.HeldRetryAgentRequest, bool](ctx, endpoint, heldRetryAgentPath, request)
	}
}

func NewKubernetesRouteCapabilityChecker(endpoint Endpoint) ports.KubernetesRouteCapabilityChecker {
	return func(ctx context.Context, request ports.KubernetesRouteCapabilityCheck) error {
		_, err := call[ports.KubernetesRouteCapabilityCheck, struct{}](ctx, endpoint, kubernetesRouteCheckPath, request)
		return err
	}
}

// transitionObservationCall names the calls whose review may wait for the
// worker to store the report at its floor.
func transitionObservationCall(method string) bool {
	return method == transitionReviewPath || method == transitionConfirmPath
}
