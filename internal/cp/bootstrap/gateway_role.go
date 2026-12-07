package bootstrap

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"io"
	"os"
	"strings"
	"time"

	"github.com/codename-dev/codename/internal/cp/gateway"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

const gatewaySignerSocketEnv = "CODENAME_GATEWAY_SIGNER_SOCKET"

func runGatewayRole(ctx context.Context, output io.Writer) int {
	if err := serveConfiguredGateway(ctx); err != nil {
		_, _ = io.WriteString(output, "gateway startup or serving failed\n")
		return 1
	}
	return 0
}

func serveConfiguredGateway(ctx context.Context) error {
	config, err := readGatewayConfig()
	if err != nil {
		return err
	}
	endpoint, err := routeRoleEndpoint(gatewaySignerSocketEnv, "CODENAME_GATEWAY_SIGNER_UID")
	if err != nil || endpoint == nil {
		return cpipc.ErrConfig
	}
	deps, err := NewGatewaySessionDependencies(*endpoint)
	if err != nil {
		return err
	}
	service, err := StartGateway(ctx, config, deps)
	if err != nil {
		return err
	}
	return service.Wait()
}

func readGatewayConfig() (GatewayConfig, error) {
	installation, err := work.ParseID(os.Getenv("CODENAME_INSTALLATION_ID"))
	if err != nil || installation == (work.ID{}) {
		return GatewayConfig{}, cpipc.ErrConfig
	}
	dsn, err := readAPISecret(os.Getenv("CODENAME_DATABASE_DSN_FILE"), 4096)
	if err != nil {
		return GatewayConfig{}, err
	}
	defer clear(dsn)
	config := GatewayConfig{DatabaseDSN: strings.TrimSpace(string(dsn)), Installation: installation,
		ListenAddress: os.Getenv("CODENAME_GATEWAY_LISTEN_ADDRESS"), Compatibility: gatewayCompatibility()}
	config.TLS, err = loadGatewayTLS(os.Getenv("CODENAME_GATEWAY_CERT_FILE"), os.Getenv("CODENAME_GATEWAY_KEY_FILE"))
	if err != nil {
		return GatewayConfig{}, err
	}
	root, err := readNodeCA(os.Getenv("CODENAME_GATEWAY_NODE_CA_FILE"))
	if err != nil {
		return GatewayConfig{}, err
	}
	config.ClientCA = x509.NewCertPool()
	config.ClientCA.AddCert(root)
	config.EdgeSocket, err = routeRoleEndpoint(edgeWorkSocketEnv, "CODENAME_EDGE_WORK_WORKER_UID")
	if err != nil {
		return GatewayConfig{}, err
	}
	config.LogSocket, err = routeRoleEndpoint("CODENAME_LOG_INTAKE_SOCKET", "CODENAME_LOG_WORKER_UID")
	return config, err
}

func gatewayCompatibility() agentwire.Compatibility {
	version := os.Getenv("CODENAME_GATEWAY_AGENT_VERSION")
	if version == "" {
		version = agentwire.HeldRetryEdgeVersion
	}
	return agentwire.Compatibility{Version: version, MinProtocol: 1, Protocol: 1, JournalSchema: 1,
		Capabilities: []string{agentwire.EdgeRouteCapability, agentwire.EdgeRouteBindingCapability, agentwire.RouteServingCertificateCapability}}
}

func NewGatewaySessionDependencies(endpoint cpipc.Endpoint) (GatewayDependencies, error) {
	call, report, err := cpipc.NewGatewaySessionSigner(endpoint)
	if err != nil {
		return GatewayDependencies{}, err
	}
	return GatewaySessionDependenciesFor(call, report), nil
}

func GatewaySessionDependenciesFor(call cpipc.GatewaySessionCall, report cpipc.GatewayReportCall) GatewayDependencies {
	return GatewayDependencies{Authority: gatewaySessionClient{call}, Relay: gatewaySessionRelay{},
		EdgeSessions: func(ctx context.Context, org work.ID, ref ports.AgentSessionRef) (EdgeReportSession, error) {
			return report(ctx, ports.RouteReportSessionRequest{Organization: org, Session: ref})
		}}
}

type gatewaySessionClient struct{ call cpipc.GatewaySessionCall }

func (c gatewaySessionClient) Authenticate(ctx context.Context, cert *x509.Certificate) (gateway.Peer, error) {
	identity := new(agentwire.Hello)
	out, err := c.call(ctx, cpipc.GatewaySessionRequest{Action: "authenticate", Leaf: cert.Raw})
	if err != nil {
		// A refusal stays one; any other failure reached no decision, and the
		// gateway asks again and then ends the stream as unavailable.
		if errors.Is(err, cpipc.ErrDenied) {
			return gateway.Peer{}, agentwire.Denied()
		}
		return gateway.Peer{}, err
	}
	if agentwire.Decode(out.Frame, identity) != nil {
		return gateway.Peer{}, cpipc.ErrUnavailable
	}
	return gateway.Peer{Identity: identity, Leaf: cert.Raw, Fingerprint: sha256.Sum256(cert.Raw), ExpiresAt: cert.NotAfter,
		Replaces: out.Replaces, RenewalCommitted: out.RenewalCommitted, RenewalOverlapUntil: out.RenewalOverlapUntil}, nil
}

func (c gatewaySessionClient) Check(ctx context.Context, peer gateway.Peer, session string) error {
	var ref work.ID
	if session != "" {
		var err error
		ref, err = work.ParseID(session)
		if err != nil {
			return agentwire.Denied()
		}
	}
	_, err := c.call(ctx, cpipc.GatewaySessionRequest{Action: "check", Leaf: peer.Leaf, Session: ref})
	return err
}

func (c gatewaySessionClient) CheckActiveSession(ctx context.Context, peer gateway.Peer, session string) error {
	return c.sessionLifecycle(ctx, peer, session, "check-active")
}

func (c gatewaySessionClient) CloseSession(ctx context.Context, peer gateway.Peer, session string) error {
	return c.sessionLifecycle(ctx, peer, session, "close")
}

func (c gatewaySessionClient) sessionLifecycle(ctx context.Context, peer gateway.Peer, session, action string) error {
	ref, err := work.ParseID(session)
	if err != nil {
		return agentwire.Denied()
	}
	_, err = c.call(ctx, cpipc.GatewaySessionRequest{Action: action, Leaf: peer.Leaf, Session: ref})
	return err
}

func (c gatewaySessionClient) Checkpoint(ctx context.Context, peer gateway.Peer, hello *agentwire.Hello, version uint32, _ []string) (*agentwire.HelloResult, error) {
	cp := new(agentwire.HelloResult)
	req := cpipc.GatewaySessionRequest{Action: "offer", Leaf: peer.Leaf}
	// A refusal stays one, and a call without a decision is returned as it
	// came, so the gateway ends the session as unavailable and the node
	// connects again, as with the standard gateway's signer calls.
	if err := c.exchange(ctx, req, hello, cp); err != nil {
		return nil, err
	}
	if cp.ProtocolVersion != version {
		return nil, agentwire.Denied()
	}
	return cp, nil
}

func (c gatewaySessionClient) Confirm(ctx context.Context, peer gateway.Peer, cp *agentwire.HelloResult, proof *agentwire.JournalProof) (agentwire.ObservationMode, error) {
	ref, err := work.ParseID(cp.SessionId)
	if err != nil {
		return 0, agentwire.Denied()
	}
	frame, err := agentwire.Encode(proof)
	if err != nil {
		return 0, err
	}
	out, err := c.call(ctx, cpipc.GatewaySessionRequest{Action: "confirm", Leaf: peer.Leaf, Session: ref, Frame: frame, RemoteAddress: peer.RemoteAddress()})
	if err != nil {
		return 0, err
	}
	if agentwire.ObservationMode(out.Mode) == agentwire.UnspecifiedMode {
		return 0, cpipc.ErrUnavailable
	}
	return agentwire.ObservationMode(out.Mode), nil
}

func (c gatewaySessionClient) Lease(ctx context.Context, peer gateway.Peer, cp *agentwire.HelloResult, beat *agentwire.Heartbeat) (*agentwire.SessionLease, error) {
	ref, err := work.ParseID(cp.SessionId)
	if err != nil {
		return nil, agentwire.Denied()
	}
	lease := new(agentwire.SessionLease)
	err = c.exchange(ctx, cpipc.GatewaySessionRequest{Action: "lease", Leaf: peer.Leaf, Session: ref}, beat, lease)
	return lease, err
}

func (c gatewaySessionClient) exchange(ctx context.Context, req cpipc.GatewaySessionRequest, frame, reply agentwire.Message) error {
	var err error
	req.Frame, err = agentwire.Encode(frame)
	if err != nil {
		return err
	}
	result, err := c.call(ctx, req)
	if err != nil {
		return err
	}
	// An answer the gateway cannot read reached no decision it can act on.
	if agentwire.Decode(result.Frame, reply) != nil {
		return cpipc.ErrUnavailable
	}
	return nil
}

func (c gatewaySessionClient) AwaitAck(ctx context.Context, peer gateway.Peer, scope gateway.Scope, sequence uint64) (*agentwire.ReceiptAck, error) {
	ref, err := work.ParseID(scope.Session)
	if err != nil {
		return nil, agentwire.Denied()
	}
	req := cpipc.GatewaySessionRequest{Action: "ack", Leaf: peer.Leaf, Session: ref, Sequence: sequence}
	tick := time.NewTicker(35 * time.Millisecond)
	defer tick.Stop()
	for {
		out, err := c.call(ctx, req)
		if err != nil {
			return nil, err
		}
		if !out.Pending {
			ack := new(agentwire.ReceiptAck)
			return ack, agentwire.Decode(out.Frame, ack)
		}
		select {
		case <-tick.C:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

type gatewaySessionRelay struct{}

func (gatewaySessionRelay) Work(context.Context, gateway.Scope) <-chan *agentwire.SignedEnvelope {
	return nil
}
func (gatewaySessionRelay) Observe(context.Context, gateway.Scope, *agentwire.Observation) error {
	return agentwire.Denied()
}
