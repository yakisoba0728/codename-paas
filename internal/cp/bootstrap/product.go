package bootstrap

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"strings"
	"time"

	"github.com/codename-dev/codename/internal/adapters/pki"
	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/cp/signer"
	"github.com/codename-dev/codename/internal/platform/config"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

const roleConfigEnv = "CODENAME_ROLE_CONFIG"

var errProductConfig = errors.New("control plane role configuration is incomplete")

type productConfig struct {
	Installation                              work.ID
	DatabaseDSNFile                           string
	Listen                                    string
	TLSCertificate, TLSKey, NodeCA, NodeCAKey string
	SigningSeed, SigningKeyID                 string
	WorkerPrincipal                           work.ID
	WorkerSocket, GatewaySocket               cpipc.Endpoint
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
		return RunWorker(ctx, WorkerConfig{DatabaseDSN: dsn, Installation: roleConfig.Installation,
			Principal: ports.SubjectID(roleConfig.WorkerPrincipal), LeaseTTL: postgres.DefaultLeaseTTL,
			ScanInterval: 250 * time.Millisecond, Signer: roleConfig.WorkerSocket,
		}, WorkerDependencies{Dispatch: dockerDispatch(roleConfig.Installation, roleConfig.WorkerPrincipal)})
	case "gateway":
		return roleConfig.runGateway(ctx, dsn)
	case "signer":
		return roleConfig.runSigner(ctx, dsn)
	default:
		return errProductConfig
	}
}

func (c productConfig) runGateway(ctx context.Context, dsn string) error {
	client, err := cpipc.NewSessionClient(c.GatewaySocket)
	if err != nil {
		return err
	}
	tlsCertificate, err := tls.LoadX509KeyPair(c.TLSCertificate, c.TLSKey)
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
	service, err := StartGateway(ctx, GatewayConfig{
		DatabaseDSN: dsn, Installation: c.Installation, ListenAddress: c.Listen, TLS: tlsCertificate, ClientCA: pool,
		Compatibility: agentwire.DockerCompatibility(), Actions: agentwire.DockerActions(),
	}, GatewayDependencies{Authority: sessions, Relay: sessions, Renewal: sessions})
	if err != nil {
		return err
	}
	return service.Wait()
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
	ca, err := c.nodeIssuer(root.Raw)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	evidence := workEvidenceStore{store: store, installation: c.Installation, keyID: c.SigningKeyID}
	workIPC, err := startWorkSigner(ctx, c.WorkerSocket, evidence, key)
	if err != nil {
		return err
	}
	authority := agentAuthority{store: store, installation: c.Installation, key: key, keyID: c.SigningKeyID, nodeCA: root.Raw, issuer: ca}
	agentIPC, err := cpipc.StartSessions(ctx, c.GatewaySocket, authority.handle)
	if err != nil {
		cancel()
		return errors.Join(err, workIPC.Wait())
	}
	stopped := make(chan error, 2)
	go func() { stopped <- workIPC.Wait() }()
	go func() { stopped <- agentIPC.Wait() }()
	first := <-stopped
	cancel()
	return errors.Join(first, <-stopped)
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

func (c productConfig) nodeIssuer(root []byte) (signer.Authority, error) {
	if c.NodeCAKey == "" {
		return nil, nil
	}
	seed, err := readOwnedSeed(c.NodeCAKey)
	if err != nil {
		return nil, err
	}
	// The seed must be loaded by the signer process only.
	defer clear(seed[:])
	return pki.New(root, ed25519.NewKeyFromSeed(seed[:]))
}
