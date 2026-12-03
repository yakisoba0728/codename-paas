package cpipc

import (
	"context"

	"github.com/codename-dev/codename/internal/ports"
)

const (
	edgeWork    = "/v1/edge/work"
	edgeSession = "/v1/edge/session"
)

func StartEdgeWorkRelay(ctx context.Context, endpoint Endpoint, publish func(context.Context, ports.SignedEnvelope) error,
	session func(context.Context, ports.RouteReportSessionRequest) (ports.RouteReportSession, error)) (*Server, error) {
	if publish == nil {
		return nil, ErrConfig
	}
	handlers := map[string]handler{
		edgeWork: procedure(func(ctx context.Context, body []byte) (bool, error) {
			return true, publish(ctx, ports.SignedEnvelope(ports.NewWirePayload(body)))
		}),
	}
	if session != nil {
		handlers[edgeSession] = procedure(session)
	}
	return serve(ctx, endpoint, handlers)
}

func NewEdgeWorkClient(endpoint Endpoint) (func(context.Context, ports.SignedEnvelope) error, error) {
	if err := endpoint.Validate(); err != nil {
		return nil, err
	}
	return func(ctx context.Context, envelope ports.SignedEnvelope) error {
		_, err := call[[]byte, bool](ctx, endpoint, edgeWork, ports.WirePayload(envelope).Bytes())
		return err
	}, nil
}

func NewRouteReportSessionClient(endpoint Endpoint) (func(context.Context, ports.RouteReportSessionRequest) (ports.RouteReportSession, error), error) {
	if err := endpoint.Validate(); err != nil {
		return nil, err
	}
	return func(ctx context.Context, request ports.RouteReportSessionRequest) (ports.RouteReportSession, error) {
		return call[ports.RouteReportSessionRequest, ports.RouteReportSession](ctx, endpoint, edgeSession, request)
	}, nil
}

const (
	routeCompletion  = "/v1/edge/route-completion"
	routeWaitRelease = "/v1/edge/route-wait-release"
)

func StartRouteCompletion(ctx context.Context, endpoint Endpoint, finalize func(context.Context, ports.RouteCompletion) error,
	release func(context.Context, ports.RouteWaitRelease) error) (*Server, error) {
	if finalize == nil || release == nil {
		return nil, ErrConfig
	}
	return serve(ctx, endpoint, map[string]handler{
		routeCompletion: procedure(func(ctx context.Context, ref ports.RouteCompletion) (bool, error) {
			return true, finalize(ctx, ref)
		}),
		routeWaitRelease: procedure(func(ctx context.Context, ref ports.RouteWaitRelease) (bool, error) {
			return true, release(ctx, ref)
		}),
	})
}

func NewRouteWaitReleaseClient(endpoint Endpoint) (func(context.Context, ports.RouteWaitRelease) error, error) {
	if err := endpoint.Validate(); err != nil {
		return nil, err
	}
	return func(ctx context.Context, ref ports.RouteWaitRelease) error {
		_, err := call[ports.RouteWaitRelease, bool](ctx, endpoint, routeWaitRelease, ref)
		return err
	}, nil
}

func NewRouteCompletionClient(endpoint Endpoint) (func(context.Context, ports.RouteCompletion) error, error) {
	if err := endpoint.Validate(); err != nil {
		return nil, err
	}
	return func(ctx context.Context, ref ports.RouteCompletion) error {
		_, err := call[ports.RouteCompletion, bool](ctx, endpoint, routeCompletion, ref)
		return err
	}, nil
}
