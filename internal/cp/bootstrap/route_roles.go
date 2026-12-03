//go:build linux

package bootstrap

import (
	"context"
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
	endpoint, err := routeRoleEndpoint(edgeSignerSocketEnv, "CODENAME_EDGE_SIGNER_WORKER_UID")
	if err == nil && endpoint == nil {
		log.WaitForShutdown(ctx, output, "signer")
		return 0
	}
	if err != nil || serveRouteSigner(ctx, *endpoint) != nil {
		_, _ = io.WriteString(output, "signer startup or serving failed\n")
		return 1
	}
	return 0
}

func serveRouteSigner(ctx context.Context, endpoint cpipc.Endpoint) error {
	installation, err := work.ParseID(os.Getenv("CODENAME_INSTALLATION_ID"))
	if err != nil || installation == (work.ID{}) {
		return cpipc.ErrConfig
	}
	key, err := readSigningKey(os.Getenv("CODENAME_WORK_SIGNING_SEED_FILE"))
	if err != nil {
		return err
	}
	store, err := openCheckpointDB(ctx, os.Getenv("CODENAME_DATABASE_DSN_FILE"), postgres.Signer)
	if err != nil {
		return err
	}
	defer store.Close()
	signer := EdgeSigner{Store: store, Installation: installation, Key: key}
	server, err := cpipc.StartSigner(ctx, endpoint, signer.SignApprovedStep)
	if err != nil {
		return err
	}
	return server.Wait()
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
		LeaseTTL: 3 * time.Minute,
	}, nil
}

func openAPIRouteCompletion(ctx context.Context, store *postgres.Store, installation work.ID) (*cpipc.Server, error) {
	endpoint, err := routeRoleEndpoint(routeCompletionSocketEnv, "CODENAME_ROUTE_COMPLETION_WORKER_UID")
	if err != nil || endpoint == nil {
		return nil, err
	}
	return cpipc.StartRouteCompletion(ctx, *endpoint, func(ctx context.Context, ref ports.RouteCompletion) error {
		err := store.FinalizeRoute(ctx, installation, ref)
		if errors.Is(err, errcode.ROUTE002) {
			return cpipc.ErrDenied
		}
		return err
	})
}
