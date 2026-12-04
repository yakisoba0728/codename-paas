package cpipc

import (
	"context"

	"github.com/codename-dev/codename/internal/ports"
)

const (
	transitionReviewPath     = "/v1/transitions/review"
	routeTransitionCheckPath = "/v1/transitions/check-route"
	transitionConfirmPath    = "/v1/transitions/confirm"
)

func StartTransitionReview(ctx context.Context, endpoint Endpoint, review ports.TransitionAdoptionReviewer,
	confirm ports.TransitionAdoptionConfirmer, check ports.RouteTransitionChecker) (*Server, error) {
	if review == nil || confirm == nil || check == nil {
		return nil, ErrConfig
	}
	return serve(ctx, endpoint, map[string]handler{
		transitionReviewPath: procedure(review),
		routeTransitionCheckPath: procedure(func(ctx context.Context, req ports.RouteTransitionCheck) (struct{}, error) {
			return struct{}{}, check(ctx, req)
		}),
		transitionConfirmPath: procedure(func(ctx context.Context, req ports.TransitionAdoptionConfirmation) (struct{}, error) {
			return struct{}{}, confirm(ctx, req)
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
