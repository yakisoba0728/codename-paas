//go:build linux

package bootstrap

import (
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/log"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
	"github.com/codename-dev/codename/internal/transport/egress"
)

const (
	edgeWorkSocketEnv        = "CODENAME_EDGE_WORK_SOCKET"
	edgeSignerSocketEnv      = "CODENAME_EDGE_SIGNER_SOCKET"
	routeCompletionSocketEnv = "CODENAME_ROUTE_COMPLETION_SOCKET"
)

func routeRoleEndpoint(pathEnv, uidEnv string) (*cpipc.Endpoint, error) {
	path, peer := os.Getenv(pathEnv), os.Getenv(uidEnv)
	if path == "" && peer == "" {
		return nil, nil
	}
	uid, err := strconv.ParseUint(peer, 10, 32)
	if err != nil {
		return nil, cpipc.ErrConfig
	}
	endpoint := &cpipc.Endpoint{Path: path, PeerUID: uint32(uid)}
	if err := endpoint.Validate(); err != nil {
		return nil, err
	}
	return endpoint, nil
}

func runRouteSignerRole(ctx context.Context, output io.Writer) int {
	endpoints, err := readSignerEndpoints()
	if err == nil && endpoints.edge == nil && endpoints.recovery == nil && endpoints.gateway == nil {
		log.WaitForShutdown(ctx, output, "signer")
		return 0
	}
	if err != nil || serveRouteSigner(ctx, endpoints) != nil {
		_, _ = io.WriteString(output, "signer startup or serving failed\n")
		return 1
	}
	return 0
}

type configuredSignerSockets struct{ edge, recovery, gateway *cpipc.Endpoint }

func readSignerEndpoints() (configuredSignerSockets, error) {
	edge, err := routeRoleEndpoint(edgeSignerSocketEnv, "CODENAME_EDGE_SIGNER_WORKER_UID")
	if err != nil {
		return configuredSignerSockets{}, err
	}
	recovery, err := routeRoleEndpoint("CODENAME_RECOVERY_NODE_SIGNER_SOCKET", "CODENAME_RECOVERY_NODE_GATEWAY_UID")
	if err != nil {
		return configuredSignerSockets{}, err
	}
	gateway, err := routeRoleEndpoint(gatewaySignerSocketEnv, "CODENAME_GATEWAY_SIGNER_GATEWAY_UID")
	return configuredSignerSockets{edge: edge, recovery: recovery, gateway: gateway}, err
}

func serveRouteSigner(ctx context.Context, sockets configuredSignerSockets) error {
	installation, err := work.ParseID(os.Getenv("CODENAME_INSTALLATION_ID"))
	if err != nil || installation == (work.ID{}) {
		return cpipc.ErrConfig
	}
	store, err := openCheckpointDB(ctx, os.Getenv("CODENAME_DATABASE_DSN_FILE"), postgres.Signer)
	if err != nil {
		return err
	}
	defer store.Close()
	run, cancel := context.WithCancel(ctx)
	defer cancel()
	servers, err := sockets.start(run, store, installation)
	if err != nil {
		cancel()
	}
	return waitSignerServers(cancel, servers, err)
}

func (s configuredSignerSockets) start(ctx context.Context, store *postgres.Store, installation work.ID) ([]*cpipc.Server, error) {
	var servers []*cpipc.Server
	if s.edge != nil {
		server, err := startEdgeSignerRole(ctx, *s.edge, store, installation)
		if err != nil {
			return nil, err
		}
		servers = append(servers, server)
	}
	if s.recovery != nil {
		server, err := startRecoveryNodeRole(ctx, *s.recovery, store, installation)
		if err != nil {
			return servers, err
		}
		servers = append(servers, server)
	}
	if s.gateway != nil {
		key, err := readSigningKey(os.Getenv("CODENAME_WORK_SIGNING_SEED_FILE"))
		if err != nil {
			return servers, err
		}
		authority := &GatewaySessionSigner{Store: store, Installation: installation, Key: key, Compatibility: gatewayCompatibility()}
		server, err := cpipc.StartGatewaySessionSigner(ctx, *s.gateway, authority.Call, authority.Report)
		if err != nil {
			return servers, err
		}
		servers = append(servers, server)
	}
	return servers, nil
}

func waitSignerServers(cancel context.CancelFunc, servers []*cpipc.Server, err error) error {
	errs := make(chan error, len(servers))
	for _, server := range servers {
		go func() { errs <- server.Wait() }()
	}
	for range servers {
		err = errors.Join(err, <-errs)
		cancel()
	}
	return err
}

func startEdgeSignerRole(ctx context.Context, endpoint cpipc.Endpoint, store *postgres.Store, installation work.ID) (*cpipc.Server, error) {
	key, err := readSigningKey(os.Getenv("CODENAME_WORK_SIGNING_SEED_FILE"))
	if err != nil {
		return nil, err
	}
	signer := EdgeSigner{Store: store, Installation: installation, Key: key}
	return cpipc.StartWorkSigner(ctx, endpoint, signer.SignApprovedStep, signer.SignLogGrant, cpipc.ConnectorSigning{Sign: signer.SignTunnelConnector, Reconnect: signer.SignConnectorReconnect})
}

func startRecoveryNodeRole(ctx context.Context, endpoint cpipc.Endpoint, store *postgres.Store, installation work.ID) (*cpipc.Server, error) {
	signer, err := configuredRecoveryNodeSigner(installation, store)
	if err != nil {
		return nil, err
	}
	return cpipc.StartRecoveryNodeSigner(ctx, endpoint, signer.Issue)
}

func runConfiguredWorker(ctx context.Context, installation work.ID, file string, checkpoint func(context.Context) error) error {
	relay, err := routeRoleEndpoint(edgeWorkSocketEnv, "CODENAME_EDGE_WORK_GATEWAY_UID")
	if err != nil {
		return err
	}
	if relay == nil {
		return checkpoint(ctx)
	}
	config, err := readRouteWorkerConfig(installation, file, relay)
	if err != nil {
		return err
	}
	run, cancel := context.WithCancel(ctx)
	defer cancel()
	errs := make(chan error, 2)
	go func() { errs <- checkpoint(run) }()
	go func() { errs <- RunWorker(run, config, WorkerDependencies{}) }()
	first := <-errs
	cancel()
	return errors.Join(first, <-errs)
}

func readRouteWorkerConfig(installation work.ID, file string, relay *cpipc.Endpoint) (WorkerConfig, error) {
	signer, err := routeRoleEndpoint(edgeSignerSocketEnv, "CODENAME_EDGE_SIGNER_UID")
	if err != nil || signer == nil {
		return WorkerConfig{}, cpipc.ErrConfig
	}
	complete, err := routeRoleEndpoint(routeCompletionSocketEnv, "CODENAME_ROUTE_COMPLETION_API_UID")
	if err != nil {
		return WorkerConfig{}, err
	}
	logIntake, err := routeRoleEndpoint("CODENAME_LOG_INTAKE_SOCKET", "CODENAME_LOG_GATEWAY_UID")
	if err != nil {
		return WorkerConfig{}, err
	}
	sources, err := readConfiguredLogSources(os.Getenv("CODENAME_LOG_SOURCES_FILE"), logIntake)
	if err != nil {
		return WorkerConfig{}, err
	}
	materials, err := routeRoleEndpoint("CODENAME_PROVIDER_MATERIAL_SOCKET", "CODENAME_PROVIDER_MATERIAL_API_UID")
	if err != nil {
		return WorkerConfig{}, err
	}
	var recoveries *RecoveryProviderRuntime
	if materials != nil {
		recoveries = &RecoveryProviderRuntime{Egress: egress.New(), Keys: readWorkerSecretKeys}
	}
	principal, err := work.ParseID(os.Getenv("CODENAME_WORKER_PRINCIPAL_ID"))
	if err != nil || principal == (work.ID{}) {
		return WorkerConfig{}, cpipc.ErrConfig
	}
	raw, err := readAPISecret(file, 4096)
	if err != nil {
		return WorkerConfig{}, err
	}
	defer clear(raw)
	return WorkerConfig{
		DatabaseDSN: strings.TrimSpace(string(raw)), Installation: installation, Principal: ports.SubjectID(principal),
		Signer: *signer, EdgeRelay: relay, RouteCompletion: complete, ScanInterval: 250 * time.Millisecond,
		LogIntake: logIntake, LogSources: sources, ProviderMaterial: materials, RecoveryProviders: recoveries,
		LeaseTTL: 3 * time.Minute,
	}, nil
}

func openAPIRouteCompletion(ctx context.Context, store *postgres.Store, installation work.ID) (*cpipc.Server, error) {
	endpoint, err := routeRoleEndpoint(routeCompletionSocketEnv, "CODENAME_ROUTE_COMPLETION_WORKER_UID")
	if err != nil || endpoint == nil {
		return nil, err
	}
	denied := func(err error) error {
		if errors.Is(err, errcode.ROUTE002) {
			return cpipc.ErrDenied
		}
		return err
	}
	return cpipc.StartRouteCompletion(ctx, *endpoint, func(ctx context.Context, ref ports.RouteCompletion) error {
		return denied(store.FinalizeRoute(ctx, installation, ref))
	}, func(ctx context.Context, ref ports.RouteWaitRelease) error {
		return denied(store.ReleaseRouteWait(ctx, installation, ref.Organization, ref.Operation))
	})
}

func readConfiguredLogSources(file string, intake *cpipc.Endpoint) ([]ports.LogSource, error) {
	if file == "" && intake == nil {
		return nil, nil
	}
	if file == "" || intake == nil {
		return nil, cpipc.ErrConfig
	}
	body, err := readAPISecret(file, 128*1024)
	if err != nil {
		return nil, err
	}
	var sources []ports.LogSource
	if json.Unmarshal(body, &sources, json.RejectUnknownMembers(true)) != nil || !validLogSources(sources) {
		return nil, cpipc.ErrConfig
	}
	return sources, nil
}
