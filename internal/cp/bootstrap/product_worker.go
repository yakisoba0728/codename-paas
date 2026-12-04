package bootstrap

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
	"github.com/codename-dev/codename/internal/transport/egress"
)

type productWorkerServices struct {
	checkpoint      bool
	backupProbe     *cpipc.Endpoint
	backupExecutor  string
	connectorSigner cpipc.Endpoint
	oci             *productOCISupply
}

func (c productConfig) configuredProductWorker(dsn string) (WorkerConfig, productWorkerServices, error) {
	for _, variable := range []string{"CODENAME_INSTALLATION_ID", "CODENAME_DATABASE_DSN_FILE",
		"CODENAME_WORKER_PRINCIPAL_ID", "CODENAME_CHECKPOINT_WORKER_ONLY"} {
		if os.Getenv(variable) != "" {
			return WorkerConfig{}, productWorkerServices{}, fmt.Errorf("worker uses its role configuration file instead of %s", variable)
		}
	}
	cfg := WorkerConfig{DatabaseDSN: dsn, Installation: c.Installation, Principal: ports.SubjectID(c.WorkerPrincipal),
		LeaseTTL: postgres.DefaultLeaseTTL, ScanInterval: 250 * time.Millisecond, Signer: c.WorkerSocket}
	services := productWorkerServices{checkpoint: c.CheckpointReplication == nil || *c.CheckpointReplication,
		backupExecutor: os.Getenv(backupExecutorSocket), connectorSigner: c.WorkerSocket}
	for _, item := range []struct {
		path, peer string
		target     **cpipc.Endpoint
	}{
		{backupProbeSocket, "CODENAME_BACKUP_API_UID", &services.backupProbe},
		{providerMaterialSocketEnv, "CODENAME_PROVIDER_MATERIAL_API_UID", &cfg.ProviderMaterial},
		{"CODENAME_TAILNET_CLAIM_SOCKET", "CODENAME_TAILNET_CLAIM_API_UID", &cfg.TailnetClaim},
		{edgeWorkSocketEnv, "CODENAME_EDGE_WORK_GATEWAY_UID", &cfg.EdgeRelay},
		{routeCompletionSocketEnv, "CODENAME_ROUTE_COMPLETION_API_UID", &cfg.RouteCompletion},
		{"CODENAME_LOG_INTAKE_SOCKET", "CODENAME_LOG_GATEWAY_UID", &cfg.LogIntake},
	} {
		endpoint, err := routeRoleEndpoint(item.path, item.peer)
		if err != nil {
			return cfg, services, fmt.Errorf("invalid worker endpoint %s", item.path)
		}
		*item.target = endpoint
	}
	if err := services.configureEdge(&cfg, c.EdgeRelay); err != nil {
		return cfg, services, err
	}
	err := c.configureOCISupply(&cfg, &services)
	return cfg, services, err
}

func (s *productWorkerServices) configureEdge(cfg *WorkerConfig, relay *cpipc.Endpoint) error {
	if relay != nil {
		if cfg.EdgeRelay != nil {
			return errors.New("worker EdgeRelay is configured in both the role file and environment")
		}
		cfg.EdgeRelay = relay
	}
	signer, err := routeRoleEndpoint(edgeSignerSocketEnv, "CODENAME_EDGE_SIGNER_UID")
	if err != nil {
		return err
	}
	connector := os.Getenv("CODENAME_TUNNEL_CONNECTOR_EDGE_FILE") != ""
	if (connector || cfg.TailnetClaim != nil) && cfg.ProviderMaterial == nil ||
		(connector || signer != nil) && cfg.EdgeRelay == nil ||
		cfg.RouteCompletion != nil && cfg.EdgeRelay == nil {
		return cpipc.ErrConfig
	}
	if signer != nil {
		s.connectorSigner = *signer
		cfg.edgeSigner = signer
	}
	cfg.LogSources, err = readConfiguredLogSources(os.Getenv("CODENAME_LOG_SOURCES_FILE"), cfg.LogIntake)
	if cfg.ProviderMaterial != nil {
		cfg.RecoveryProviders = &RecoveryProviderRuntime{Egress: egress.New(), Keys: readWorkerSecretKeys}
	}
	return err
}

func (s productWorkerServices) configureProviders(cfg WorkerConfig, deps *WorkerDependencies, store *postgres.Store,
	keys *workerSecretKeys) (*signedConnectors, error) {
	if cfg.ProviderMaterial == nil {
		return nil, nil
	}
	intake, err := cpipc.NewMaterialClient(*cfg.ProviderMaterial)
	if err != nil {
		return nil, err
	}
	connector, err := configuredSignedConnectors(store, keys, s.connectorSigner, cfg.EdgeRelay)
	if err != nil {
		return nil, err
	}
	outbound := egress.New()
	deps.ProviderAccounts = &ProviderAccountWorker{currentKeys: keys.current.Load, Egress: outbound, Activate: intake.ActivateProviderAccount}
	deps.Tailnet = &TailnetWorkerDependencies{currentKeys: keys.current.Load, Egress: outbound, Materials: intake}
	deps.Tunnels = &TunnelWorkerDependencies{currentKeys: keys.current.Load, Egress: outbound, Materials: intake, Finalizer: intake}
	if connector != nil {
		deps.Tunnels.Connectors = connector
	}
	return connector, nil
}

func (s productWorkerServices) backupHandler(cfg WorkerConfig, store *postgres.Store, keys *workerSecretKeys) (ports.DispatchHandler, error) {
	if s.backupExecutor == "" {
		return nil, nil
	}
	execute, err := cpipc.NewBackupArchiveClient(s.backupExecutor)
	if err != nil {
		return nil, err
	}
	backup := backupJobWorker{store: store, keys: keys, outbound: egress.New(), execute: execute, holder: cfg.Installation, socket: s.backupExecutor}
	return backup.handle, nil
}

func (s productWorkerServices) start(ctx context.Context, cfg WorkerConfig, store *postgres.Store, keys *workerSecretKeys,
	run func(context.Context) error) (func(context.Context) error, []*cpipc.Server, error) {
	if s.checkpoint {
		run = withWorkerTask(run, checkpointReplication(ctx, store, cfg.Installation, os.Stderr).Run)
	}
	edge, err := configuredEdgeWorker(ctx, store, cfg.Installation)
	if err != nil || s.backupProbe == nil {
		return run, []*cpipc.Server{edge}, err
	}
	probe, err := cpipc.StartBackupProbe(ctx, *s.backupProbe, backupProbeWorker(store, keys, egress.New()))
	return run, []*cpipc.Server{edge, probe}, err
}

func withWorkerTask(run, task func(context.Context) error) func(context.Context) error {
	return func(ctx context.Context) error {
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		return waitProductPair(cancel, func() error { return run(ctx) }, func() error { return task(ctx) })
	}
}
