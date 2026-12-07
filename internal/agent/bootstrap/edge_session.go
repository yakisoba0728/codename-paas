package bootstrap

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/codename-dev/codename/internal/agent/executor"
	"github.com/codename-dev/codename/internal/agent/session"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/workcodec"
)

const edgeSessionConfigEnv = "CODENAME_AGENT_EDGE_SESSION_FILE"

type edgeSessionRegistration struct {
	Installation  work.ID            `json:"installationId"`
	Organization  work.ID            `json:"organizationId"`
	Agent         work.ID            `json:"agentId"`
	Target        work.ID            `json:"targetId"`
	Enrollment    uint64             `json:"enrollmentGeneration"`
	Trust         uint64             `json:"trustGeneration"`
	Version       string             `json:"agentVersion"`
	Certificate   string             `json:"certificateFile"`
	PrivateKey    string             `json:"privateKeyFile"`
	CABundle      string             `json:"gatewayCAFile"`
	CAFingerprint string             `json:"gatewayCAFingerprint"`
	NodeKeyID     string             `json:"nodeKeyId"`
	WorkKeyID     string             `json:"workKeyId"`
	WorkKey       string             `json:"workPublicKey"`
	LogSources    []sessionLogSource `json:"logSources,omitempty"`
	// EnrollmentAddress and ReturnDirectory, both or neither, let the edge prove the return
	// of its expired certificate and keep what the return issued (D-028 5항).
	EnrollmentAddress string `json:"enrollmentAddress,omitempty"`
	ReturnDirectory   string `json:"returnDirectory,omitempty"`
}

func runEdgeSession(ctx context.Context, args []string, path string, components RuntimeComponents) error {
	if components.Journal == nil || components.Executor == nil {
		return session.ErrAuthority
	}
	data, err := readEdgeConfig(path)
	if err != nil {
		return err
	}
	var config edgeSessionRegistration
	if err := json.Unmarshal(data, &config, json.RejectUnknownMembers(true)); err != nil || !config.valid() {
		return session.ErrAuthority
	}
	edge, ok := components.Executor.(executor.EdgeRoutes)
	if !ok || edge.Target.TargetID != config.Target || edge.Target.AgentID != config.Agent {
		return session.ErrAuthority
	}
	flags := flag.NewFlagSet("edge-session", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	endpoint := flags.String("gateway", "", "")
	if err := flags.Parse(args); err != nil {
		return err
	}
	// Log replays reach the gateway through the client of the session that runs now.
	current := new(edgeClient)
	logs, err := openSessionLogs(ctx, current, config.LogSources)
	if err != nil {
		return err
	}
	defer logs.close()
	reports := runtimeReportSource{components.Journal, components.Executor, edge.Target}
	var bound *edgeBinding
	defer func() { bound.close() }()
	for ctx.Err() == nil {
		retry := time.Second
		next, err := config.bind(ctx, strings.TrimSuffix(*endpoint, "/"), components, bound)
		switch {
		case errors.Is(err, errReturnPending):
			retry = 5 * time.Second
		case err != nil:
			return err
		default:
			bound = next
			_ = config.serveEdgeBinding(ctx, strings.TrimSuffix(*endpoint, "/"), bound, current, reports, logs)
		}
		t := time.NewTimer(retry)
		select {
		case <-ctx.Done():
		case <-t.C:
		}
		t.Stop()
	}
	return nil
}

func (c edgeSessionRegistration) serveEdgeBinding(ctx context.Context, gateway string, bound *edgeBinding,
	current *edgeClient, reports runtimeReportSource, logs sessionLogs) error {
	return runRenewingSession(ctx, bound.certificate, func(ctx context.Context, cert tls.Certificate, replacement bool,
		ready func(context.Context) error, next chan<- tls.Certificate) error {
		client := bound.client
		if !cert.Leaf.Equal(bound.certificate.Leaf) {
			var err error
			client, err = c.openClient(gateway, cert)
			if err != nil {
				return err
			}
			defer client.CloseIdleConnections()
		}
		edgeSession := bound.session
		edgeSession.Client = client
		edgeSession.RequireWorkLease = replacement
		edgeSession.Ready = func(ctx context.Context) error {
			if err := ready(ctx); err != nil {
				return err
			}
			current.client.Store(client)
			return nil
		}
		if len(logs.replays) != 0 {
			edgeSession.ReplayLogs = logs.replay
		}
		edgeSession.Renewals = bound.credentials.renewals(ctx, cert, next)
		edgeSession.Reports = reports.start(ctx)
		return edgeSession.Run(ctx)
	})
}

// edgeClient forwards log replays to the client of the session that runs now.
type edgeClient struct {
	client atomic.Pointer[agentwire.Client]
}

func (c *edgeClient) OpenData(ctx context.Context) agentwire.Stream {
	return c.client.Load().OpenData(ctx)
}

// edgeBinding keeps the session and the certificate it uses for mTLS.
type edgeBinding struct {
	generation  uint64
	certificate tls.Certificate
	credentials sessionConfig
	client      *agentwire.Client
	session     session.Session
}

func (b *edgeBinding) close() {
	if b != nil {
		b.client.CloseIdleConnections()
	}
}

// bind binds the edge session to the node's newest credentials and keeps the binding while
// they stay the same. Its tunnel connector opens tokens with the node's current sealing key.
// Once the certificate expired, the node proves its return and waits until a person
// approves it; the returned certificate, enrollment generation and sealing key then bind
// the next session (D-028 5항, D-069).
func (c edgeSessionRegistration) bind(ctx context.Context, gateway string, components RuntimeComponents, bound *edgeBinding) (*edgeBinding, error) {
	node, err := c.returnSession().credentials(ctx)
	if err != nil {
		return nil, err
	}
	defer clear(node.sealingKey)
	if bound != nil && bound.generation == node.config.EnrollmentGeneration && bound.certificate.Leaf.Equal(node.certificate.Leaf) {
		return bound, nil
	}
	if components.connector != nil {
		if node.config.EnrollmentGeneration > c.Enrollment {
			if err := components.connector.provisioned.retire(); err != nil {
				return nil, err
			}
		}
		if components.connector, err = components.connector.withSealingKey(node.sealingKey); err != nil {
			return nil, err
		}
	}
	client, err := c.openClient(gateway, node.certificate)
	if err != nil {
		return nil, err
	}
	c.Enrollment = node.config.EnrollmentGeneration
	runner, err := c.session(client, node.identity, components)
	if err != nil {
		client.CloseIdleConnections()
		return nil, err
	}
	bound.close()
	return &edgeBinding{generation: c.Enrollment, certificate: node.certificate, credentials: node.config,
		client: client, session: runner}, nil
}

// returnSession is the view of the registration that loads the node's credentials and proves its return.
func (c edgeSessionRegistration) returnSession() sessionConfig {
	return sessionConfig{
		Identity: c.PrivateKey, Certificate: c.Certificate, CA: c.CABundle, CAFingerprint: c.CAFingerprint,
		InstallationID: c.Installation, OrganizationID: c.Organization, AgentID: c.Agent, TargetID: c.Target,
		EnrollmentGeneration: c.Enrollment, TrustGeneration: c.Trust, SigningKeyID: c.WorkKeyID, SigningPublicKey: c.WorkKey,
		EnrollmentAddress: c.EnrollmentAddress, ReturnDirectory: c.ReturnDirectory,
	}
}

func readEdgeConfig(path string) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, session.ErrAuthority
	}
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, session.ErrAuthority
	}
	defer func() { _ = root.Close() }()
	file, err := root.Open(filepath.Base(path))
	if err != nil {
		return nil, session.ErrAuthority
	}
	data, err := io.ReadAll(io.LimitReader(file, 8193))
	if err = errors.Join(err, file.Close()); err != nil || len(data) > 8192 {
		return nil, session.ErrAuthority
	}
	return data, nil
}

func (c edgeSessionRegistration) valid() bool {
	return c.Installation != (work.ID{}) && c.Organization != (work.ID{}) && c.Agent != (work.ID{}) &&
		c.Target != (work.ID{}) && c.Enrollment > 0 && c.Trust > 0 && (c.EnrollmentAddress == "") == (c.ReturnDirectory == "") &&
		c.NodeKeyID != "" && c.WorkKeyID != "" && workcodec.EdgeRouteRequirement().Allows(c.Version, []string{workcodec.EdgeRouteCapability})
}

func (c edgeSessionRegistration) openClient(endpoint string, identity tls.Certificate) (*agentwire.Client, error) {
	caPEM, err := readEdgeConfig(c.CABundle)
	if err != nil {
		return nil, session.ErrAuthority
	}
	ca, rest := pem.Decode(caPEM)
	if ca == nil || len(strings.TrimSpace(string(rest))) != 0 || ca.Type != "CERTIFICATE" {
		return nil, session.ErrAuthority
	}
	root, err := x509.ParseCertificate(ca.Bytes)
	fingerprint := sha256.Sum256(ca.Bytes)
	if err != nil || c.CAFingerprint != hex.EncodeToString(fingerprint[:]) {
		return nil, session.ErrAuthority
	}
	return agentwire.NewClient(endpoint, root, fingerprint, identity)
}

func (c edgeSessionRegistration) session(client *agentwire.Client, key ed25519.PrivateKey, components RuntimeComponents) (session.Session, error) {
	pub, err := hex.DecodeString(c.WorkKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return session.Session{}, session.ErrAuthority
	}
	engine := executor.Executor{Journal: components.Journal, Runtime: components.Executor,
		Bind: func(_ context.Context, w *workcodec.SignedEnvelope) (runtime.VerifiedEnvelope, error) {
			return workcodec.BindEdgeRoute(w)
		}}
	runner := session.Session{
		Client: client, Journal: components.Journal, Executor: engine,
		Identity: workcodec.EdgeHello(c.Installation, c.Organization, c.Agent, c.Target, c.Enrollment, c.Trust),
		Compatibility: agentwire.Compatibility{Version: workcodec.HeldRetryEdgeVersion, MinProtocol: 1, Protocol: 1, JournalSchema: 1,
			Capabilities: []string{workcodec.EdgeRouteCapability, workcodec.EdgeRouteBindingCapability, workcodec.RouteServingCertificateCapability}},
		Actions: map[work.ActionKind]agentwire.ActionRequirement{work.ActionApplyRoute: workcodec.EdgeRouteRequirement()},
		KeyID:   c.NodeKeyID,
		Sign: func(_ context.Context, body []byte) ([]byte, error) {
			return ed25519.Sign(key, body), nil
		},
		Verify: func(_ context.Context, keyID string, body, signature []byte) error {
			if keyID != c.WorkKeyID || !ed25519.Verify(ed25519.PublicKey(pub), body, signature) {
				return session.ErrAuthority
			}
			return nil
		},
	}
	if components.connector != nil {
		bindConnectorWork(&engine, components.connector, runner.Verify)
		advertiseConnector(runner.Actions, &runner.Compatibility)
		runner.ReconnectConnector = components.connector.reconnect(components.Journal, runner.Verify)
		runner.Executor = engine
	}
	return runner, nil
}
