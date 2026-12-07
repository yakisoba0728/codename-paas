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
	"github.com/codename-dev/codename/internal/platform/lifecycle"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

type GatewayConfig struct {
	DatabaseDSN    string
	Installation   work.ID
	ListenAddress  string
	TLS            tls.Certificate
	ClientCA       *x509.CertPool
	Compatibility  agentwire.Compatibility
	Actions        map[work.ActionKind]agentwire.ActionRequirement
	ClusterActions map[work.ActionKind]agentwire.ActionRequirement
	EdgeSocket     *cpipc.Endpoint
	LogSocket      *cpipc.Endpoint
}

type GatewayDependencies struct {
	Authority    gateway.Authority
	Relay        gateway.Relay
	Renewal      gateway.Renewal
	Rotation     gateway.Rotation
	Quarantine   ports.IdentityQuarantineIngress
	Logs         gateway.LogAuthority
	LogGrants    func(context.Context, gateway.Scope) <-chan *agentwire.DataStreamGrant
	EdgeSessions EdgeReportSessions
}

type Gateway struct {
	*lifecycle.Task
	Address string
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
	if deps.Relay == nil {
		return nil, cpipc.ErrConfig
	}
	run, cancel := context.WithCancel(ctx)
	relay := &gateway.EdgeRelay{Relay: deps.Relay}
	deps.Relay = relay
	actions := make(map[work.ActionKind]agentwire.ActionRequirement, len(config.Actions)+1)
	maps.Copy(actions, config.Actions)
	actions[work.ActionApplyRoute] = agentwire.EdgeRouteRequirement()
	actions[work.ActionEnsureTunnelConnector] = agentwire.ConnectorRequirement()
	actions[work.ActionRetireTunnelConnector] = agentwire.ConnectorRequirement()
	config.Actions = actions
	config.Compatibility.Capabilities = edgeCapabilities(config.Compatibility.Capabilities)
	var sessions func(context.Context, ports.RouteReportSessionRequest) (ports.RouteReportSession, error)
	if deps.EdgeSessions != nil {
		sessions = func(ctx context.Context, request ports.RouteReportSessionRequest) (ports.RouteReportSession, error) {
			session, err := deps.EdgeSessions(ctx, request.Organization, request.Session)
			if errors.Is(err, errcode.AGENT003) {
				return ports.RouteReportSession{}, cpipc.ErrDenied
			}
			return session, err
		}
	}
	ipc, err := cpipc.StartEdgeWorkRelay(run, *config.EdgeSocket, relay.Publish, sessions)
	if err != nil {
		cancel()
		return nil, err
	}
	g, err := startGateway(run, config, deps)
	if err != nil {
		cancel()
		return nil, errors.Join(err, ipc.Wait())
	}
	return &Gateway{Address: g.Address, Task: lifecycle.Start(func() error {
		return waitProductPair(cancel, g.Wait, ipc.Wait)
	})}, nil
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
		Authority: deps.Authority, Relay: deps.Relay, Renewal: deps.Renewal, Rotation: deps.Rotation, Quarantine: deps.Quarantine, Logs: deps.Logs, LogGrants: deps.LogGrants,
		Inbox: GatewayInbox(config.Installation, storeInbox{store}), Compatibility: config.Compatibility, Actions: config.Actions,
		ClusterActions: config.ClusterActions,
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
	run := &Gateway{Address: listener.Addr().String()}
	run.Task = lifecycle.Start(func() error {
		defer store.Close()
		stop := context.AfterFunc(ctx, func() { _ = server.Close() })
		defer stop()
		err := server.ServeTLS(listener, "", "")
		if ctx.Err() == nil {
			return err
		}
		return nil
	})
	return run, nil
}

func startEnrollmentGateway(ctx context.Context, address string, certificate tls.Certificate, endpoint cpipc.Endpoint) (*Gateway, error) {
	intake, err := newEnrollmentRelay(endpoint)
	if err != nil {
		return nil, err
	}
	server, err := gateway.Enrollment(certificate, agentwire.EnrollmentIntake(intake), intake.audit)
	if err != nil {
		return nil, err
	}
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	server.BaseContext = func(net.Listener) context.Context { return ctx }
	run := &Gateway{Address: listener.Addr().String()}
	run.Task = lifecycle.Start(func() error {
		stop := context.AfterFunc(ctx, func() { _ = server.Close() })
		defer stop()
		if err := server.ServeTLS(listener, "", ""); ctx.Err() == nil {
			return err
		}
		return nil
	})
	return run, nil
}

// GatewayInbox is the gateway's receipt inbox: it takes a frame only for the
// installation it serves and only within the size the inbox holds, then
// queues it in next. A frame too large to hold is refused with its own reason.
func GatewayInbox(installation work.ID, next gateway.ReceiptInbox) gateway.ReceiptInbox {
	return gatewayInbox{installation: installation, next: next}
}

type gatewayInbox struct {
	installation work.ID
	next         gateway.ReceiptInbox
}

func (inbox gatewayInbox) Insert(ctx context.Context, scope gateway.Scope, frame []byte) error {
	installation, err := work.ParseID(scope.Installation)
	if err != nil || installation != inbox.installation {
		return cpipc.ErrDenied
	}
	if _, err := work.ParseID(scope.Organization); err != nil {
		return cpipc.ErrDenied
	}
	// The node's wire takes larger frames than the inbox holds. Sending the
	// same frame again cannot succeed, so the inbox refuses it.
	if len(frame) == 0 {
		return cpipc.ErrDenied
	}
	if len(frame) > postgres.MaxReceiptFrame {
		return gateway.ErrInboxFrameTooLarge
	}
	return inbox.next.Insert(ctx, scope, frame)
}

// storeInbox queues a checked frame in the gateway's database.
type storeInbox struct{ store *postgres.Store }

func (inbox storeInbox) Insert(ctx context.Context, scope gateway.Scope, frame []byte) error {
	org, err := work.ParseID(scope.Organization)
	if err != nil {
		return cpipc.ErrDenied
	}
	err = inbox.store.InsertReceipt(ctx, org, frame)
	if errors.Is(err, postgres.ErrTenantScope) {
		// Another database role or no organization: the CP's configuration.
		return gateway.ErrInboxConfig
	}
	return err
}

type enrollmentRelay struct{ client *cpipc.EnrollmentClient }

func newEnrollmentRelay(endpoint cpipc.Endpoint) (*enrollmentRelay, error) {
	client, err := cpipc.NewEnrollmentClient(endpoint)
	if err != nil {
		return nil, err
	}
	return &enrollmentRelay{client}, nil
}

func (r enrollmentRelay) audit(ctx context.Context, event gateway.EnrollmentEvent) error {
	return r.client.Audit(ctx, cpipc.EnrollmentAttempt{Procedure: event.Procedure, Admitted: event.Admitted})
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

type enrollmentIPC struct{ intake agentwire.EnrollmentIntake }

func (a enrollmentIPC) Enroll(ctx context.Context, body []byte) ([]byte, error) {
	return receiveEnrollment(ctx, body, new(agentwire.EnrollRequest), a.intake.Enroll)
}

func (a enrollmentIPC) Return(ctx context.Context, body []byte) ([]byte, error) {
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

func edgeCapabilities(capabilities []string) []string {
	result := slices.Clone(capabilities)
	for _, capability := range []string{agentwire.EdgeRouteCapability, agentwire.EdgeRouteBindingCapability, agentwire.ConnectorCapability,
		agentwire.RouteServingCertificateCapability} {
		if !slices.Contains(result, capability) {
			result = append(result, capability)
		}
	}
	return result
}
