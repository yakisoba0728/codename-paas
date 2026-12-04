package cpipc

import (
	"context"
	"net/netip"
	"time"

	"github.com/codename-dev/codename/internal/ports"
)

const gatewayAuthority = "/v1/gateway/session"
const gatewayReportSession = "/v1/gateway/report-session"

type GatewaySessionRequest struct {
	Action        string
	Leaf, Frame   []byte
	Session       ports.ID
	Sequence      uint64
	RemoteAddress netip.Addr
}

type GatewaySessionResult struct {
	Frame               []byte
	Mode                int32
	Pending             bool
	Replaces            ports.Digest
	RenewalCommitted    bool
	RenewalOverlapUntil time.Time
}

type GatewaySessionCall func(context.Context, GatewaySessionRequest) (GatewaySessionResult, error)
type GatewayReportCall func(context.Context, ports.RouteReportSessionRequest) (ports.RouteReportSession, error)

func StartGatewaySessionSigner(ctx context.Context, endpoint Endpoint, call GatewaySessionCall, report GatewayReportCall) (*Server, error) {
	if call == nil || report == nil {
		return nil, ErrConfig
	}
	return serve(ctx, endpoint, map[string]handler{gatewayAuthority: procedure(call), gatewayReportSession: procedure(report)})
}

func NewGatewaySessionSigner(endpoint Endpoint) (GatewaySessionCall, GatewayReportCall, error) {
	if err := endpoint.Validate(); err != nil {
		return nil, nil, err
	}
	request := func(ctx context.Context, req GatewaySessionRequest) (GatewaySessionResult, error) {
		return call[GatewaySessionRequest, GatewaySessionResult](ctx, endpoint, gatewayAuthority, req)
	}
	report := func(ctx context.Context, req ports.RouteReportSessionRequest) (ports.RouteReportSession, error) {
		return call[ports.RouteReportSessionRequest, ports.RouteReportSession](ctx, endpoint, gatewayReportSession, req)
	}
	return request, report, nil
}
