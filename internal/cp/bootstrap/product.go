package bootstrap

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/codename-dev/codename/internal/adapters/pki"
	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/cp/signer"
	"github.com/codename-dev/codename/internal/platform/clock"
	"github.com/codename-dev/codename/internal/platform/config"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

const roleConfigEnv = "CODENAME_ROLE_CONFIG"

var errProductConfig = errors.New("control plane role configuration is incomplete")

type productConfig struct {
	Installation                              work.ID
	DatabaseDSNFile                           string
	Listen, EnrollmentListen                  string
	TLSCertificate, TLSKey, NodeCA, NodeCAKey string
	SigningSeed, SigningKeyID                 string
	EnrollmentTokenKey                        string
	WorkerPrincipal                           work.ID
	CheckpointReplication                     *bool
	GitHub                                    *productGitHubConfig
	SupplyIntake                              *cpipc.Endpoint
	RegistryGC                                *productRegistryConfig
	ReleaseRollouts                           bool
	WorkerSocket, GatewaySocket               cpipc.Endpoint
	EdgeRelay                                 *cpipc.Endpoint
	EnrollmentLookupSocket                    cpipc.Endpoint
}

func runProductRole(ctx context.Context, role, configPath string) error {
	raw, err := config.ReadPrivate(configPath)
	if err != nil {
		return errProductConfig
	}
	var roleConfig productConfig
	if json.Unmarshal(raw, &roleConfig, json.RejectUnknownMembers(true)) != nil || roleConfig.Installation == (work.ID{}) ||
		roleConfig.DatabaseDSNFile == "" {
		return errProductConfig
	}
	rawDSN, err := config.ReadPrivate(roleConfig.DatabaseDSNFile)
	if err != nil {
		return errProductConfig
	}
	defer clear(rawDSN)
	dsn := strings.TrimSpace(string(rawDSN))
	switch role {
	case "worker":
		return roleConfig.runWorker(ctx, dsn)
	case "gateway":
		return roleConfig.runGateway(ctx, dsn)
	case "signer":
		return roleConfig.runSigner(ctx, dsn)
	default:
		return errProductConfig
	}
}

func (c productConfig) runWorker(ctx context.Context, dsn string) error {
	if _, err := readWorkerSecretKeys(); errors.Is(err, errSecretKeyPermissions) {
		return err
	}
	for delay := time.Second; ; delay = min(2*delay, 8*time.Second) {
		err := c.workerSession(ctx, dsn)
		if ctx.Err() != nil {
			return nil
		}
		if !postgres.TemporaryConnectionError(err) {
			return err
		}
		slog.WarnContext(ctx, "worker database unavailable; retrying", "delay", delay)
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
}

func (c productConfig) workerSession(ctx context.Context, dsn string) error {
	config, role, err := c.configuredProductWorker(dsn)
	if err != nil {
		return err
	}
	deps := WorkerDependencies{
		Dispatch: dockerDispatch(c.Installation, c.WorkerPrincipal), productGitHub: c.GitHub,
		productRollouts: c.ReleaseRollouts, productWorker: &role,
	}
	if c.RegistryGC != nil {
		credential, err := c.RegistryGC.configure(&deps)
		if err != nil {
			return err
		}
		defer credential.Destroy()
	}
	return RunWorker(ctx, config, deps)
}

func (c productConfig) runGateway(ctx context.Context, dsn string) error {
	client, err := cpipc.NewSessionClient(c.GatewaySocket)
	if err != nil {
		return err
	}
	tlsCertificate, err := loadGatewayTLS(c.TLSCertificate, c.TLSKey)
	if err != nil {
		return errProductConfig
	}
	root, err := readNodeCA(c.NodeCA)
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	sessions := gatewaySessions{client: client, installation: c.Installation}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	compatibility := agentwire.DockerCompatibility()
	compatibility.Capabilities = edgeCapabilities(compatibility.Capabilities)
	actions := agentwire.DockerActions()
	actions[work.ActionApplyRoute] = agentwire.EdgeRouteRequirement()
	actions[work.ActionRunBuild] = agentwire.ActionRequirement{Version: "0.1.0"}
	actions[work.ActionDeliverSecret] = agentwire.ActionRequirement{Version: "0.1.0"}
	service, err := StartGateway(ctx, GatewayConfig{
		DatabaseDSN: dsn, Installation: c.Installation, ListenAddress: c.Listen, TLS: tlsCertificate, ClientCA: pool, EdgeSocket: c.EdgeRelay,
		Compatibility: compatibility, Actions: actions, ClusterActions: agentwire.KubernetesActions(),
	}, GatewayDependencies{Authority: sessions, Relay: sessions, Renewal: sessions, Rotation: sessions, Quarantine: client})
	if err != nil {
		return err
	}
	if c.EnrollmentListen == "" {
		return service.Wait()
	}
	enrollment, err := startEnrollmentGateway(ctx, c.EnrollmentListen, tlsCertificate, c.GatewaySocket)
	if err != nil {
		cancel()
		return errors.Join(err, service.Wait())
	}
	return waitProductPair(cancel, service.Wait, enrollment.Wait)
}

func loadGatewayTLS(certPath, keyPath string) (tls.Certificate, error) {
	certificate, err := config.ReadPublic(certPath)
	if err != nil {
		return tls.Certificate{}, err
	}
	key, err := config.ReadTLSKey(keyPath)
	if err != nil {
		return tls.Certificate{}, err
	}
	defer clear(key)
	return tls.X509KeyPair(certificate, key)
}

func (c productConfig) runSigner(ctx context.Context, dsn string) error {
	if c.SigningKeyID == "" {
		return errProductConfig
	}
	key, err := readSigningKey(c.SigningSeed)
	if err != nil {
		return err
	}
	root, err := readNodeCA(c.NodeCA)
	if err != nil {
		return err
	}
	store, err := postgres.Open(ctx, dsn, postgres.Signer, 4)
	if err != nil {
		return err
	}
	defer store.Close()
	ca, replacement, err := c.nodeIssuer(root.Raw)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	versions := &heldRetryHellos{}
	evidence := workEvidenceStore{store: store, installation: c.Installation, keyID: c.SigningKeyID, retryVersions: versions}
	edge := EdgeSigner{Store: store, Installation: c.Installation, Key: key}
	workIPC, err := StartSigner(ctx, SignerConfig{Socket: c.WorkerSocket, key: key,
		connectors: cpipc.ConnectorSigning{Sign: edge.SignTunnelConnector, Reconnect: edge.SignConnectorReconnect},
		quarantine: store.HeldIdentityQuarantined(c.Installation)}, evidence)
	if err != nil {
		return err
	}
	authority := agentAuthority{store: store, installation: c.Installation, key: key, keyID: c.SigningKeyID, nodeCA: root.Raw, issuer: ca, replacement: replacement, retryVersions: versions}
	if err := authority.configureRegistry(c.EnrollmentTokenKey, c.EnrollmentLookupSocket); err != nil {
		cancel()
		return errors.Join(err, workIPC.Wait())
	}
	handlers := enrollmentIPC{intake: authority}
	agentIPC, err := cpipc.StartAgentGateway(ctx, c.GatewaySocket, authority.handle,
		cpipc.EnrollmentHandlers{Enroll: handlers.Enroll, Return: handlers.Return}, authority.auditEnrollment,
		cpipc.QuarantineHandlers{Active: authority.ActiveQuarantine, Record: authority.RecordQuarantine})
	if err != nil {
		cancel()
		return errors.Join(err, workIPC.Wait())
	}
	endpoint, err := routeRoleEndpoint(transitionSignerSocket, "CODENAME_TRANSITION_SIGNER_API_UID")
	if err != nil {
		cancel()
		return errors.Join(err, workIPC.Wait(), agentIPC.Wait())
	}
	servers := []*cpipc.Server{workIPC, agentIPC}
	if endpoint != nil {
		review, err := startTransitionReview(ctx, *endpoint, store, c.Installation, versions)
		if err != nil {
			cancel()
			return waitSignerServers(cancel, servers, err)
		}
		servers = append(servers, review)
	}
	edgeEndpoint, err := routeRoleEndpoint(edgeSignerSocketEnv, "CODENAME_EDGE_SIGNER_WORKER_UID")
	if err != nil {
		cancel()
		return waitSignerServers(cancel, servers, err)
	}
	if edgeEndpoint != nil {
		server, err := startEdgeSigner(ctx, *edgeEndpoint, edge)
		if err != nil {
			cancel()
			return waitSignerServers(cancel, servers, err)
		}
		servers = append(servers, server)
	}
	return waitProductPair(cancel, func() error {
		return waitSignerServers(cancel, servers, nil)
	}, func() error {
		return runCheckpointRecorder(ctx, store, c.Installation, func() {
			slog.WarnContext(ctx, "checkpoint revocation recording incomplete")
		})
	})
}

func waitProductPair(cancel context.CancelFunc, first, second func() error) error {
	stopped := make(chan error, 2)
	go func() { stopped <- first() }()
	go func() { stopped <- second() }()
	err := <-stopped
	cancel()
	return errors.Join(err, <-stopped)
}

func readNodeCA(path string) (*x509.Certificate, error) {
	body, err := config.ReadPublic(path)
	if err != nil {
		return nil, errProductConfig
	}
	block, rest := pem.Decode(body)
	if block == nil || block.Type != "CERTIFICATE" || strings.TrimSpace(string(rest)) != "" {
		return nil, errProductConfig
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !cert.IsCA {
		return nil, errProductConfig
	}
	return cert, nil
}

func (c productConfig) nodeIssuer(root []byte) (signer.Authority, *signer.ReplacementAuthority, error) {
	if c.NodeCAKey == "" {
		return nil, nil, nil
	}
	seed, err := readOwnedSeed(c.NodeCAKey)
	if err != nil {
		return nil, nil, err
	}
	// The seed and challenge key stay in the signer process.
	defer clear(seed[:])
	ca, err := pki.New(root, ed25519.NewKeyFromSeed(seed[:]))
	if err != nil {
		return nil, nil, err
	}
	mac := hmac.New(sha256.New, seed[:])
	_, _ = mac.Write([]byte("codename/signer/node-challenge-secret/1\x00"))
	_, _ = mac.Write(c.Installation[:])
	material := mac.Sum(nil)
	defer clear(material)
	replacement, err := signer.NewReplacementAuthority(signer.Authority(ca), clock.Real{}, id.Random{}, [32]byte(material))
	return ca, replacement, err
}
