package bootstrap

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"maps"
	"net"
	"slices"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/cp/gateway"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

type GatewayConfig struct {
	DatabaseDSN   string
	Installation  work.ID
	ListenAddress string
	TLS           tls.Certificate
	ClientCA      *x509.CertPool
	Compatibility agentwire.Compatibility
	Actions       map[work.ActionKind]agentwire.ActionRequirement
	EdgeSocket    *cpipc.Endpoint
	LogSocket     *cpipc.Endpoint
}

type GatewayDependencies struct {
	Authority    gateway.Authority
	Relay        gateway.Relay
	Renewal      gateway.Renewal
	Logs         gateway.LogAuthority
	LogGrants    func(context.Context, gateway.Scope) <-chan *agentwire.DataStreamGrant
	EdgeSessions EdgeReportSessions
}

type Gateway struct {
	Address string
	done    chan struct{}
	err     error
}

func (g *Gateway) Wait() error {
	<-g.done
	return g.err
}

func StartGateway(ctx context.Context, config GatewayConfig, deps GatewayDependencies) (*Gateway, error) {
	if config.LogSocket != nil {
		if deps.Logs != nil || deps.LogGrants != nil {
			return nil, cpipc.ErrConfig
		}
		commit, err := cpipc.NewLogClient(*config.LogSocket)
		if err != nil {
			return nil, err
		}
		grantPull, err := cpipc.NewLogGrantPull(*config.LogSocket)
		if err != nil {
			return nil, err
		}
		deps.Logs, deps.LogGrants = GatewayLogHandlers(commit, grantPull)
	}
	if config.EdgeSocket == nil {
		return startGateway(ctx, config, deps)
	}
	if deps.Relay == nil || deps.EdgeSessions == nil {
		return nil, cpipc.ErrConfig
	}
	run, cancel := context.WithCancel(ctx)
	relay := &gateway.EdgeRelay{Relay: deps.Relay}
	deps.Relay = relay
	actions := make(map[work.ActionKind]agentwire.ActionRequirement, len(config.Actions)+1)
	maps.Copy(actions, config.Actions)
	actions[work.ActionApplyRoute] = agentwire.EdgeRouteRequirement()
	config.Actions = actions
	if !slices.Contains(config.Compatibility.Capabilities, agentwire.EdgeRouteCapability) {
		config.Compatibility.Capabilities = append(slices.Clone(config.Compatibility.Capabilities), agentwire.EdgeRouteCapability)
	}
	ipc, err := cpipc.StartEdgeWorkRelay(run, *config.EdgeSocket, relay.Publish, func(ctx context.Context, request ports.RouteReportSessionRequest) (ports.RouteReportSession, error) {
		session, err := deps.EdgeSessions(ctx, request.Organization, request.Session)
		if errors.Is(err, errcode.AGENT003) {
			return ports.RouteReportSession{}, cpipc.ErrDenied
		}
		return session, err
	})
	if err != nil {
		cancel()
		return nil, err
	}
	g, err := startGateway(run, config, deps)
	if err != nil {
		cancel()
		return nil, errors.Join(err, ipc.Wait())
	}
	out := &Gateway{Address: g.Address, done: make(chan struct{})}
	go func() {
		defer close(out.done)
		errs := make(chan error, 2)
		go func() { errs <- g.Wait() }()
		go func() { errs <- ipc.Wait() }()
		first := <-errs
		cancel()
		out.err = errors.Join(first, <-errs)
	}()
	return out, nil
}

func startGateway(ctx context.Context, config GatewayConfig, deps GatewayDependencies) (*Gateway, error) {
	if config.Installation == (work.ID{}) || len(config.TLS.Certificate) == 0 || config.TLS.PrivateKey == nil {
		return nil, errors.New("gateway requires an installation and TLS certificate")
	}
	store, err := postgres.Open(ctx, config.DatabaseDSN, postgres.Gateway, 2)
	if err != nil {
		return nil, err
	}
	service := gateway.Gateway{
		Authority: deps.Authority, Relay: deps.Relay, Renewal: deps.Renewal, Logs: deps.Logs, LogGrants: deps.LogGrants,
		Inbox: gatewayInbox{store, config.Installation}, Compatibility: config.Compatibility, Actions: config.Actions,
	}
	server, err := service.Operations(config.TLS, config.ClientCA)
	if err != nil {
		store.Close()
		return nil, err
	}
	if config.ListenAddress != "" {
		server.Addr = config.ListenAddress
	}
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", server.Addr)
	if err != nil {
		store.Close()
		return nil, err
	}
	server.BaseContext = func(net.Listener) context.Context { return ctx }
	run := &Gateway{Address: listener.Addr().String(), done: make(chan struct{})}
	go func() {
		defer close(run.done)
		defer store.Close()
		stop := context.AfterFunc(ctx, func() { _ = server.Close() })
		defer stop()
		err := server.ServeTLS(listener, "", "")
		if ctx.Err() == nil {
			run.err = err
		}
	}()
	return run, nil
}

type gatewayInbox struct {
	store        *postgres.Store
	installation work.ID
}

func (inbox gatewayInbox) Insert(ctx context.Context, scope gateway.Scope, frame []byte) error {
	installation, err := work.ParseID(scope.Installation)
	if err != nil || installation != inbox.installation {
		return cpipc.ErrDenied
	}
	org, err := work.ParseID(scope.Organization)
	if err != nil {
		return cpipc.ErrDenied
	}
	return inbox.store.InsertReceipt(ctx, org, frame)
}

type enrollmentRelay struct{ client *cpipc.EnrollmentClient }

func NewEnrollmentRelay(endpoint cpipc.Endpoint) (agentwire.EnrollmentIntake, error) {
	client, err := cpipc.NewEnrollmentClient(endpoint)
	if err != nil {
		return nil, err
	}
	return enrollmentRelay{client}, nil
}

func (r enrollmentRelay) Enroll(ctx context.Context, req *agentwire.EnrollRequest) (*agentwire.EnrollResponse, error) {
	return relayEnrollment(ctx, req, new(agentwire.EnrollResponse), r.client.Enroll)
}

func (r enrollmentRelay) Return(ctx context.Context, req *agentwire.ReturnRequest) (*agentwire.ReturnResponse, error) {
	return relayEnrollment(ctx, req, new(agentwire.ReturnResponse), r.client.Return)
}

func relayEnrollment[T agentwire.Message](ctx context.Context, req agentwire.Message, res T, call func(context.Context, []byte) ([]byte, error)) (T, error) {
	var zero T
	body, err := agentwire.Encode(req)
	if err != nil {
		return zero, cpipc.ErrDenied
	}
	out, err := call(ctx, body)
	if err != nil {
		return zero, err
	}
	if err := agentwire.Decode(out, res); err != nil {
		return zero, cpipc.ErrUnavailable
	}
	return res, nil
}

type apiEnrollment struct{ intake agentwire.EnrollmentIntake }

func StartAPIEnrollment(ctx context.Context, endpoint cpipc.Endpoint, intake agentwire.EnrollmentIntake) (*cpipc.Server, error) {
	if intake == nil {
		return nil, cpipc.ErrConfig
	}
	handlers := apiEnrollment{intake}
	return cpipc.StartEnrollment(ctx, endpoint, cpipc.EnrollmentHandlers{Enroll: handlers.Enroll, Return: handlers.Return})
}

func (a apiEnrollment) Enroll(ctx context.Context, body []byte) ([]byte, error) {
	return receiveEnrollment(ctx, body, new(agentwire.EnrollRequest), a.intake.Enroll)
}

func (a apiEnrollment) Return(ctx context.Context, body []byte) ([]byte, error) {
	return receiveEnrollment(ctx, body, new(agentwire.ReturnRequest), a.intake.Return)
}

func receiveEnrollment[I, O agentwire.Message](ctx context.Context, body []byte, req I, handle func(context.Context, I) (O, error)) ([]byte, error) {
	if err := agentwire.Decode(body, req); err != nil {
		return nil, cpipc.ErrDenied
	}
	response, err := handle(ctx, req)
	if err != nil {
		return nil, err
	}
	return agentwire.Encode(response)
}
