//go:build linux

package bootstrap

import (
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"os"
	"strconv"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/log"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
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
	if err == nil && endpoints.edge == nil && endpoints.recovery == nil && endpoints.gateway == nil && endpoints.transition == nil && os.Getenv("CODENAME_DATABASE_DSN_FILE") == "" {
		log.WaitForShutdown(ctx, output, "signer")
		return 0
	}
	if err != nil || serveRouteSigner(ctx, endpoints, output) != nil {
		_, _ = io.WriteString(output, "signer startup or serving failed\n")
		return 1
	}
	return 0
}

type configuredSignerSockets struct{ edge, recovery, gateway, transition *cpipc.Endpoint }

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
	if err != nil {
		return configuredSignerSockets{}, err
	}
	transition, err := routeRoleEndpoint(transitionSignerSocket, "CODENAME_TRANSITION_SIGNER_API_UID")
	return configuredSignerSockets{edge: edge, recovery: recovery, gateway: gateway, transition: transition}, err
}

func serveRouteSigner(ctx context.Context, sockets configuredSignerSockets, output io.Writer) error {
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
		return waitSignerServers(cancel, servers, err)
	}
	record := func() error {
		return runCheckpointRecorder(run, store, installation, func() {
			_, _ = io.WriteString(output, "checkpoint revocation recording incomplete\n")
		})
	}
	if len(servers) == 0 {
		return record()
	}
	return waitProductPair(cancel, record, func() error { return waitSignerServers(cancel, servers, nil) })
}

func runCheckpointRecorder(ctx context.Context, store *postgres.Store, installation work.ID, warn func()) error {
	const interval = 10 * time.Second
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	files := checkpointKeyFiles{path: checkpointKeysPath, signerUID: os.Geteuid()}
	for {
		cycle, cancel := context.WithTimeout(ctx, interval-time.Second)
		for cycle.Err() == nil {
			n, err := store.RecordCheckpointRevocations(cycle, installation, files.read)
			if err != nil && ctx.Err() == nil {
				warn()
			}
			if err != nil || n == 0 {
				break
			}
		}
		cancel()
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

func (s configuredSignerSockets) start(ctx context.Context, store *postgres.Store, installation work.ID) ([]*cpipc.Server, error) {
	versions := &heldRetryHellos{}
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
		authority := &GatewaySessionSigner{Store: store, Installation: installation, Key: key, Compatibility: gatewayCompatibility(), retryVersions: versions}
		server, err := cpipc.StartGatewaySessionSigner(ctx, *s.gateway, authority.Call, authority.Report)
		if err != nil {
			return servers, err
		}
		servers = append(servers, server)
	}
	if s.transition != nil {
		server, err := startTransitionReview(ctx, *s.transition, store, installation, versions)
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
	return startEdgeSigner(ctx, endpoint, EdgeSigner{Store: store, Installation: installation, Key: key})
}

func startEdgeSigner(ctx context.Context, endpoint cpipc.Endpoint, signer EdgeSigner) (*cpipc.Server, error) {
	return cpipc.StartWorkSigner(ctx, endpoint, signer.SignApprovedStep, signer.SignLogGrant, cpipc.ConnectorSigning{Sign: signer.SignTunnelConnector, Reconnect: signer.SignConnectorReconnect}, nil)
}

func startRecoveryNodeRole(ctx context.Context, endpoint cpipc.Endpoint, store *postgres.Store, installation work.ID) (*cpipc.Server, error) {
	signer, err := configuredRecoveryNodeSigner(installation, store)
	if err != nil {
		return nil, err
	}
	return cpipc.StartRecoveryNodeSigner(ctx, endpoint, signer.Issue)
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
