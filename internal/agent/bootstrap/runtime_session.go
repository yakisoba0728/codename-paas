package bootstrap

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	kubeexec "github.com/codename-dev/codename/internal/adapters/kubernetes"
	"github.com/codename-dev/codename/internal/agent/executor"
	"github.com/codename-dev/codename/internal/agent/journal"
	"github.com/codename-dev/codename/internal/agent/secretfiles"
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
	// EnrollmentAddress and ReturnDirectory, both or neither, let the agent prove the
	// return of its expired certificate and keep what the return issued (D-028 5항).
	EnrollmentAddress string `json:"enrollmentAddress"`
	ReturnDirectory   string `json:"returnDirectory"`
}

func (s runtimeSessionConfig) bind(ctx context.Context, config RuntimeConfig, components RuntimeComponents) (RuntimeComponents, error) {
	if components.Executor == nil || !filepath.IsAbs(config.JournalPath) || s.Organization == (work.ID{}) ||
		s.EnrollmentGeneration == 0 || s.TrustGeneration == 0 ||
		s.CPKeyID == "" || s.KeyID == "" || s.Version == "" {
		return components, errcode.AGENT001
	}
	configured := s
	returning, err := s.returnSession(config)
	if err != nil {
		return components, err
	}
	s, seal, err := s.withReturn(returning)
	if err != nil {
		return components, err
	}
	defer clear(seal)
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
	// A return binds the session again from these components.
	base := components
	pulls, err := s.bindRuntimeExecutor(&runner, config, &components, bind, action, seal,
		returning != nil && s.EnrollmentGeneration > returning.EnrollmentGeneration)
	if err != nil {
		return components, err
	}
	components.session = &configuredSession{config: s, runner: runner, pins: pins, returning: returning, pulls: pulls}
	if returning != nil {
		components.session.rebind = func(ctx context.Context) (RuntimeComponents, error) {
			return configured.bind(ctx, config, base)
		}
	}
	if config.Role != work.RoleBuilder {
		// Observe through the runtime so the pull wrapper does not hide optional reporting methods.
		components.session.reports = runtimeReportSource{local, base.Executor, config.Target}
	}
	return components, nil
}

func (s runtimeSessionConfig) bindRuntimeExecutor(runner *session.Session, config RuntimeConfig, components *RuntimeComponents,
	bind executor.Bind, action work.ActionKind, seal []byte, returned bool) (*imagePullRuntime, error) {
	if returned {
		if err := retireRuntimeSealing(config, *components); err != nil {
			return nil, errcode.New(errcode.AGENT001, err)
		}
	}
	if err := s.bindSealing(config, components, seal); err != nil {
		return nil, err
	}
	runner.Journal = components.Journal
	engine := executor.Executor{Journal: components.Journal, Bind: bind, Runtime: components.Executor}
	runner.Actions = map[work.ActionKind]workcodec.ActionRequirement{action: {Version: "0.1.0"}}
	if _, ok := components.Executor.(executor.EdgeRoutes); ok {
		runner.Compatibility.Capabilities = append(runner.Compatibility.Capabilities, workcodec.EdgeRouteCapability, workcodec.EdgeRouteBindingCapability,
			workcodec.RouteServingCertificateCapability)
		runner.Actions[work.ActionApplyRoute] = workcodec.EdgeRouteRequirement()
	}
	if config.Role == work.RoleClusterConnector {
		runner.Compatibility.Capabilities = append(runner.Compatibility.Capabilities, work.CapabilityRestart)
		if config.Kubernetes != nil && kubernetesGatewayRoutes(config.Kubernetes.Routing).Accepts() {
			runner.Compatibility.Capabilities = append(runner.Compatibility.Capabilities, workcodec.KubernetesGatewayRouteCapability,
				workcodec.RouteServingCertificateCapability)
			runner.Actions[work.ActionApplyRoute] = workcodec.KubernetesGatewayRouteRequirement()
		}
		configureClusterVerification(runner, config, components.Executor, s.Organization)
	}
	pulls, canPull := components.Executor.(*imagePullRuntime)
	if config.Role == work.RoleBuilder || canPull {
		runner.Actions[work.ActionDeliverSecret] = workcodec.ActionRequirement{Version: "0.1.0"}
	}
	if config.Role == work.RoleWorkload {
		runner.Compatibility.Capabilities = append(runner.Compatibility.Capabilities, workcodec.DockerServingCapability)
	}
	if config.Role == work.RoleWorkload || config.Role == work.RoleClusterConnector {
		runner.Actions[work.ActionRetireRevision] = workcodec.ActionRequirement{Version: "0.1.0"}
	}
	if components.connector != nil {
		bindConnectorWork(&engine, components.connector, runner.Verify)
		advertiseConnector(runner.Actions, &runner.Compatibility)
		runner.ReconnectConnector = components.connector.reconnect(components.Journal, runner.Verify)
	}
	runner.Executor = engine
	return pulls, nil
}

func (s runtimeSessionConfig) withReturn(returning *sessionConfig) (runtimeSessionConfig, []byte, error) {
	if returning == nil {
		return s, nil, nil
	}
	current, seal, err := returning.returnedSession()
	if err != nil {
		return s, nil, errcode.New(errcode.AGENT001, err)
	}
	s.EnrollmentGeneration, s.CertificateFile = current.EnrollmentGeneration, current.Certificate
	return s, seal, nil
}

func retireRuntimeSealing(config RuntimeConfig, components RuntimeComponents) error {
	if config.Role == work.RoleBuilder {
		provisioned := sealingKeyFile{file: config.Builder.SealingKeyFile, public: config.Builder.SealingPublicKey}
		return provisioned.retire()
	}
	if components.connector != nil {
		return components.connector.provisioned.retire()
	}
	return nil
}

func (s runtimeSessionConfig) bindSealing(config RuntimeConfig, components *RuntimeComponents, seal []byte) error {
	if config.Role == work.RoleWorkload {
		pulls, err := newImagePullRuntime(components.Executor, secretfiles.Identity{
			InstallationID: config.Installation, OrganizationID: s.Organization, AgentID: config.Target.AgentID,
			EnrollmentGeneration: work.Generation(s.EnrollmentGeneration),
		}, s.ReturnDirectory, seal)
		if pulls != nil {
			components.Executor = pulls
		}
		return err
	}
	if config.Role == work.RoleBuilder {
		if err := bindBuilderMaterial(s, config, components, seal); err != nil {
			return err
		}
	}
	if components.connector == nil {
		return nil
	}
	connector, err := components.connector.withSealingKey(seal)
	if err != nil {
		return err
	}
	components.connector = connector
	return nil
}

// returnSession is the view of the session that proves the node's return: nil unless the
// session names an enrollment address and a return directory, both or neither.
func (s runtimeSessionConfig) returnSession(config RuntimeConfig) (*sessionConfig, error) {
	if s.EnrollmentAddress == "" && s.ReturnDirectory == "" {
		return nil, nil
	}
	returning := &sessionConfig{
		Identity: s.KeyFile, Certificate: s.CertificateFile, CA: s.RootFile, CAFingerprint: s.RootFingerprint,
		InstallationID: config.Installation, OrganizationID: s.Organization, AgentID: config.Target.AgentID, TargetID: config.Target.TargetID,
		EnrollmentGeneration: s.EnrollmentGeneration, TrustGeneration: s.TrustGeneration,
		SigningKeyID: s.CPKeyID, SigningPublicKey: s.CPPublicKey,
		EnrollmentAddress: s.EnrollmentAddress, ReturnDirectory: s.ReturnDirectory,
	}
	if !returning.valid() {
		return nil, errcode.AGENT001
	}
	return returning, nil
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
	config  runtimeSessionConfig
	runner  session.Session
	pins    sessionPins
	reports runtimeReportSource
	pulls   *imagePullRuntime
	// returning proves the node's return once its certificate expired, and rebind binds
	// the session to what the return issued (D-028 5항). Both are nil without a return.
	returning *sessionConfig
	rebind    func(context.Context) (RuntimeComponents, error)
}

func (s *configuredSession) run(ctx context.Context, gateway string) error {
	current, release, err := s.returned(ctx)
	if err != nil {
		return err
	}
	defer release()
	return defaultReconnect.run(ctx, func(ctx context.Context, attempt int) error {
		identity := current.pins.identity
		if attempt > 0 {
			identity = current.installedIdentity()
		}
		return current.connect(ctx, gateway, identity)
	})
}

// installedIdentity is the certificate the node holds now: a renewal in an
// earlier session installed its certificate under the same key. The pinned
// identity stands when the installed one cannot be read or has another key.
func (s *configuredSession) installedIdentity() tls.Certificate {
	installed, err := tls.LoadX509KeyPair(s.config.CertificateFile, s.config.KeyFile)
	pinned, ok := s.pins.identity.PrivateKey.(ed25519.PrivateKey)
	if err != nil || installed.Leaf == nil || !ok || !pinned.Equal(installed.PrivateKey) {
		return s.pins.identity
	}
	return installed
}

// reconnectPolicy paces the sessions a node opens again after the CP ended
// one as unavailable (session.Transient): the pause starts at first, doubles
// up to max, and starts over after a session that lasted settled.
type reconnectPolicy struct{ first, max, settled time.Duration }

var defaultReconnect = reconnectPolicy{first: time.Second, max: 30 * time.Second, settled: time.Minute}

// run opens sessions until one ends for any reason but the CP ending it as
// unavailable. A refusal (permission_denied), a diverged journal or a local
// failure still ends the node's session as before.
func (p reconnectPolicy) run(ctx context.Context, connect func(context.Context, int) error) error {
	delay := p.first
	for attempt := 0; ; attempt++ {
		started := time.Now()
		err := connect(ctx, attempt)
		if !session.Transient(err) || ctx.Err() != nil {
			return err
		}
		if time.Since(started) >= p.settled {
			delay = p.first
		}
		// The reason is a fixed label, never the raw error.
		slog.WarnContext(ctx, "agent session ended as unavailable; connecting again",
			"reason", session.FailureReason(err), "retry_in", delay)
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
		delay = min(2*delay, p.max)
	}
}

func (s *configuredSession) connect(ctx context.Context, gateway string, identity tls.Certificate) error {
	pins := s.pins
	renewal := sessionConfig{Certificate: s.config.CertificateFile,
		EnrollmentGeneration: s.config.EnrollmentGeneration, TrustGeneration: s.config.TrustGeneration}
	return runRenewingSession(ctx, identity, func(ctx context.Context, cert tls.Certificate, replacement bool,
		ready func(context.Context) error, next chan<- tls.Certificate) error {
		client, err := agentwire.NewClient(gateway, pins.root, pins.fingerprint, cert)
		if err != nil {
			return err
		}
		defer client.CloseIdleConnections()
		ready, release := s.pulls.sessionScope(ready)
		defer release()
		runner := s.runner
		runner.Client, runner.Ready, runner.Renewals = client, ready, renewal.renewals(ctx, cert, next)
		runner.RequireWorkLease = replacement
		if s.reports.executor != nil {
			runner.Reports = s.reports.start(ctx)
		}
		return runner.Run(ctx)
	})
}

// returned is the session that the node's newest credentials bind. Once the certificate
// expired, the node proves its return and waits until a person approves it; the session
// that binds the returned certificate and sealing key then replaces this one, and
// release closes the build material vault that it opened.
func (s *configuredSession) returned(ctx context.Context) (*configuredSession, func(), error) {
	for s.returning != nil {
		node, err := s.returning.credentials(ctx)
		clear(node.sealingKey)
		if err == nil && node.config.EnrollmentGeneration == s.runner.Identity.EnrollmentGeneration {
			break
		}
		if err == nil {
			bound, err := s.rebind(ctx)
			if err != nil {
				return nil, nil, err
			}
			release := func() {}
			switch executor := bound.Executor.(type) {
			case builderWork:
				release = func() { _ = executor.Close() }
			case *imagePullRuntime:
				release = executor.release
			}
			return bound.session, release, nil
		}
		if !errors.Is(err, errReturnPending) {
			return nil, nil, err
		}
		timer := time.NewTimer(5 * time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, nil, ctx.Err()
		case <-timer.C:
		}
	}
	return s, func() {}, nil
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
			Routes: kubernetesGatewayRoutes(config.Kubernetes.Routing),
		}).Bind, work.ActionEnsureRevision
	}
	return nil, 0
}

// kubernetesGatewayRoutes normalizes the connector Gateway setting the same
// way the Kubernetes executor does.
func kubernetesGatewayRoutes(routing kubeexec.Config) executor.KubernetesGatewayRoutes {
	name, namespace := routing.GatewayName, routing.GatewayNamespace
	if name == "" {
		name = routing.Gateway
	}
	if namespace == "" {
		namespace = routing.Namespace
	}
	return executor.KubernetesGatewayRoutes{Profile: routing.Profile, GatewayName: name, GatewayNamespace: namespace,
		GatewayListener: routing.GatewayListener, Listener: routing.Listener}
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
