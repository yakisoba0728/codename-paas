package bootstrap

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"os"
	"path/filepath"

	"github.com/codename-dev/codename/internal/agent/executor"
	"github.com/codename-dev/codename/internal/agent/journal"
	"github.com/codename-dev/codename/internal/agent/session"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/workcodec"
)

// The runtime registration points to the credentials and trust pins provisioned
// for this agent. The session verifies the CP checkpoint before accepting work.
type runtimeSessionConfig struct {
	Organization         work.ID `json:"organizationId"`
	EnrollmentGeneration uint64  `json:"enrollmentGeneration"`
	TrustGeneration      uint64  `json:"trustGeneration"`
	CertificateFile      string  `json:"certificateFile"`
	KeyFile              string  `json:"keyFile"`
	RootFile             string  `json:"rootFile"`
	RootFingerprint      string  `json:"rootFingerprint"`
	CPKeyID              string  `json:"cpKeyId"`
	CPPublicKey          string  `json:"cpPublicKey"`
	KeyID                string  `json:"keyId"`
	Version              string  `json:"version"`
}

func (s runtimeSessionConfig) bind(ctx context.Context, config RuntimeConfig, components RuntimeComponents) (RuntimeComponents, error) {
	if components.Executor == nil || !filepath.IsAbs(config.JournalPath) || s.Organization == (work.ID{}) ||
		s.EnrollmentGeneration == 0 || s.TrustGeneration == 0 ||
		s.CPKeyID == "" || s.KeyID == "" || s.Version == "" {
		return components, errcode.AGENT001
	}
	pins, err := s.loadPins()
	if err != nil {
		return components, err
	}
	runner := session.Session{
		Identity: &workcodec.Hello{
			InstallationId: config.Installation.String(), OrgId: s.Organization.String(),
			AgentId: config.Target.AgentID.String(), TargetId: config.Target.TargetID.String(),
			EnrollmentGeneration: s.EnrollmentGeneration, TrustGeneration: s.TrustGeneration,
		},
		// The hello names the journal format the CP negotiates. Local journal
		// migrations only expand it, so they do not change what is advertised.
		Compatibility: workcodec.Compatibility{Version: s.Version, Protocol: 1, MinProtocol: 1, JournalSchema: 1},
		KeyID:         s.KeyID, Sign: pins.sign, Verify: pins.verify,
	}
	bind, action := sessionAction(config, runner.Identity, pins.verify)
	if bind == nil {
		return components, errcode.RUN001
	}
	local := components.Journal
	if local == nil {
		local, err = journal.Open(ctx, config.JournalPath, config.Target.AgentID.String())
		if err != nil {
			return components, errcode.AGENT002
		}
		components.Journal = local
	}
	if config.Role == work.RoleBuilder {
		if err := bindBuilderMaterial(s, config, &components); err != nil {
			return components, err
		}
	}
	runner.Journal = local
	engine := executor.Executor{Journal: local, Bind: bind, Runtime: components.Executor}
	runner.Actions = map[work.ActionKind]workcodec.ActionRequirement{action: {Version: "0.1.0"}}
	_, edgeRoutes := components.Executor.(executor.EdgeRoutes)
	if edgeRoutes {
		runner.Compatibility.Capabilities = append(runner.Compatibility.Capabilities, workcodec.EdgeRouteCapability)
		runner.Actions[work.ActionApplyRoute] = workcodec.EdgeRouteRequirement()
	}
	if config.Role == work.RoleClusterConnector {
		runner.Compatibility.Capabilities = append(runner.Compatibility.Capabilities, work.CapabilityRestart)
		configureClusterVerification(&runner, config, components.Executor, s.Organization)
	}
	if config.Role == work.RoleBuilder {
		runner.Actions[work.ActionDeliverSecret] = workcodec.ActionRequirement{Version: "0.1.0"}
	}
	if config.Role == work.RoleWorkload || config.Role == work.RoleClusterConnector {
		runner.Actions[work.ActionRetireRevision] = workcodec.ActionRequirement{Version: "0.1.0"}
	}
	if components.connector != nil {
		bindConnectorWork(&engine, components.connector, runner.Verify)
		advertiseConnector(runner.Actions, &runner.Compatibility)
		runner.ReconnectConnector = components.connector.reconnect(local, runner.Verify)
	}
	runner.Executor = engine
	components.session = &configuredSession{runner: runner, pins: pins}
	// The edge gateway accepts the signed route work receipts. It does not
	// have an inbox for unsolicited edge resource observations.
	if config.Role != work.RoleBuilder && !edgeRoutes {
		components.session.reports = runtimeReportSource{local, components.Executor, config.Target}
	}
	return components, nil
}

func configureClusterVerification(runner *session.Session, config RuntimeConfig, executor runtime.RuntimeExecutor, org work.ID) {
	routing := config.Kubernetes.Routing
	if routing.Profile != runtime.ProfileGateway {
		return
	}
	binding := agentwire.GatewayBindingCapability(org, config.Target.TargetID, routing.Namespace, routing.GatewayNamespace,
		routing.GatewayName, routing.Listener)
	if binding == "" {
		return
	}
	runner.Compatibility.Capabilities = append(runner.Compatibility.Capabilities, binding)
	if verifier, ok := executor.(runtime.ClusterVerifier); ok {
		runner.VerifyCluster = func(ctx context.Context) error {
			capabilities, err := verifier.VerifyCluster(ctx, config.Target)
			if err == nil && len(capabilities.Diagnostics) != 0 {
				return errcode.RUN002
			}
			return err
		}
	}
}

type configuredSession struct {
	runner  session.Session
	pins    sessionPins
	reports runtimeReportSource
}

func (s *configuredSession) run(ctx context.Context, gateway string) error {
	client, err := agentwire.NewClient(gateway, s.pins.root, s.pins.fingerprint, s.pins.identity)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	runner := s.runner
	runner.Client = client
	reportContext, cancel := context.WithCancel(ctx)
	defer cancel()
	if s.reports.executor != nil {
		runner.Reports = s.reports.start(reportContext)
	}
	return runner.Run(ctx)
}

func sessionAction(config RuntimeConfig, hello *workcodec.Hello, verify session.Verify) (executor.Bind, work.ActionKind) {
	switch {
	case config.Role == work.RoleBuilder && config.Builder != nil:
		hello.TargetKind, hello.Roles = workcodec.ServerTarget, []workcodec.AgentRole{workcodec.BuilderRole}
		return (executor.BuilderBinder{Target: config.Target, Installation: config.Installation, Verify: verify}).Bind, work.ActionRunBuild
	case config.Role == work.RoleWorkload && config.DockerSocket != "":
		hello.TargetKind, hello.Roles = workcodec.ServerTarget, []workcodec.AgentRole{workcodec.WorkloadRole}
		return (executor.DockerRevisionBinder{
			Target: config.Target, Installation: config.Installation, Verify: verify,
		}).Bind, work.ActionEnsureRevision
	case config.Role == work.RoleEdge && config.Edge != nil && (len(config.Edge.Peers) != 0 || len(config.Edge.PeerRanges) != 0):
		hello.TargetKind, hello.Roles = workcodec.ServerTarget, []workcodec.AgentRole{workcodec.EdgeRole}
		binder := executor.EdgeRouteBinder{
			Target: config.Target, Installation: config.Installation, Peers: config.Edge.Peers, PeerRanges: config.Edge.PeerRanges, Verify: verify,
		}
		if config.Edge.ACMEResolver != "" || config.Edge.Tunnel != nil {
			return binder.BindExposure, work.ActionApplyRoute
		}
		return binder.Bind, work.ActionApplyRoute
	case config.Role == work.RoleClusterConnector && config.Kubernetes != nil:
		hello.TargetKind, hello.Roles = workcodec.ClusterTarget, []workcodec.AgentRole{workcodec.ClusterConnector}
		return (executor.KubernetesRevisionBinder{
			Target: config.Target, Installation: config.Installation, Namespace: config.Kubernetes.Routing.Namespace, Verify: verify,
		}).Bind, work.ActionEnsureRevision
	}
	return nil, 0
}

type sessionPins struct {
	root        *x509.Certificate
	fingerprint [32]byte
	identity    tls.Certificate
	sign        func(context.Context, []byte) ([]byte, error)
	verify      session.Verify
}

func (s runtimeSessionConfig) loadPins() (sessionPins, error) {
	if !filepath.IsAbs(s.CertificateFile) || !filepath.IsAbs(s.KeyFile) || !filepath.IsAbs(s.RootFile) {
		return sessionPins{}, errcode.AGENT001
	}
	pin, pinErr := hex.DecodeString(s.RootFingerprint)
	cpKey, keyErr := hex.DecodeString(s.CPPublicKey)
	if pinErr != nil || keyErr != nil || len(pin) != 32 || len(cpKey) != ed25519.PublicKeySize {
		return sessionPins{}, errcode.AGENT001
	}
	pemRoot, err := os.ReadFile(s.RootFile)
	if err != nil {
		return sessionPins{}, errcode.AGENT001
	}
	certificate, _ := pem.Decode(pemRoot)
	if certificate == nil || certificate.Type != "CERTIFICATE" {
		return sessionPins{}, errcode.AGENT001
	}
	root, err := x509.ParseCertificate(certificate.Bytes)
	if err != nil || sha256.Sum256(root.Raw) != [32]byte(pin) {
		return sessionPins{}, errcode.AGENT001
	}
	identity, err := tls.LoadX509KeyPair(s.CertificateFile, s.KeyFile)
	if err != nil {
		return sessionPins{}, errcode.AGENT001
	}
	key, ok := identity.PrivateKey.(ed25519.PrivateKey)
	if !ok {
		return sessionPins{}, errcode.AGENT001
	}
	return sessionPins{
		root: root, fingerprint: [32]byte(pin), identity: identity,
		sign: func(_ context.Context, message []byte) ([]byte, error) { return ed25519.Sign(key, message), nil },
		verify: func(_ context.Context, keyID string, message, signature []byte) error {
			if keyID != s.CPKeyID || !ed25519.Verify(cpKey, message, signature) {
				return workcodec.ErrWorkDenied
			}
			return nil
		},
	}, nil
}
