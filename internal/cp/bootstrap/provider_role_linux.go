//go:build linux

package bootstrap

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/queue"
	"github.com/codename-dev/codename/internal/adapters/secrets"
	"github.com/codename-dev/codename/internal/cp/worker"
	"github.com/codename-dev/codename/internal/domain/operations"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
	"github.com/codename-dev/codename/internal/transport/egress"
)

func runWorkerWithProviders(ctx context.Context, output io.Writer, primary func(context.Context) int) int {
	keysPath := os.Getenv(providerWorkerKeysEnv)
	if keysPath == "" {
		return primary(ctx)
	}
	run, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan int, 1)
	go func() {
		done <- primary(run)
		cancel()
	}()
	err := serveProviderWorker(run, keysPath)
	cancel()
	status := <-done
	if err != nil && ctx.Err() == nil && !errors.Is(err, context.Canceled) {
		_, _ = io.WriteString(output, "provider worker startup or serving failed\n")
		return 1
	}
	return status
}

func serveProviderWorker(ctx context.Context, keysPath string) error {
	installation, err := work.ParseID(os.Getenv("CODENAME_INSTALLATION_ID"))
	if err != nil {
		return cpipc.ErrConfig
	}
	holder, err := work.ParseID(os.Getenv("CODENAME_WORKER_PRINCIPAL_ID"))
	if err != nil || holder == (work.ID{}) {
		return cpipc.ErrConfig
	}
	raw, err := readAPISecret(os.Getenv("CODENAME_DATABASE_DSN_FILE"), 4096)
	if err != nil {
		return err
	}
	defer clear(raw)
	store, err := postgres.OpenWorker(ctx, strings.TrimSpace(string(raw)), installation, 8, 3*time.Minute)
	clear(raw)
	if err != nil {
		return err
	}
	defer store.Close()
	return runProviderQueue(ctx, store, installation, holder, keysPath)
}

func runProviderQueue(ctx context.Context, store *postgres.Store, installation, holder ports.ID, keysPath string) error {
	keys, err := readProviderWorkerKeys(keysPath)
	if err != nil {
		return err
	}
	endpoint, err := workerProviderEndpoint("CODENAME_PROVIDER_MATERIAL_SOCKET", "CODENAME_PROVIDER_MATERIAL_API_UID")
	if err != nil || endpoint == nil {
		return cpipc.ErrConfig
	}
	intake, err := cpipc.NewMaterialClient(*endpoint)
	if err != nil {
		return err
	}
	connector, err := configuredSignedConnectors(store, keys)
	if err != nil {
		return err
	}
	tunnels := TunnelWorker{Store: store, Installation: installation, Holder: holder}
	if connector != nil {
		tunnels.TunnelWorkerDependencies = TunnelWorkerDependencies{
			Keys: keys, Egress: egress.New(), Connectors: connector, Materials: intake, Finalizer: intake,
		}
	}
	outbound := egress.New()
	accounts := ProviderAccountWorker{Store: store, Installation: installation, Holder: holder,
		Keys: keys, Egress: outbound, Activate: intake.ActivateProviderAccount, Next: tunnels.Handle}
	tailnet := TailnetWorker{Store: store, Installation: installation, Holder: holder, Next: accounts.Handle,
		TailnetWorkerDependencies: TailnetWorkerDependencies{Keys: keys, Egress: outbound, Materials: intake}}
	claims, err := workerProviderEndpoint("CODENAME_TAILNET_CLAIM_SOCKET", "CODENAME_TAILNET_CLAIM_API_UID")
	if err != nil {
		return err
	}
	river, err := queue.NewRiver(store.QueuePool(), store.DispatchBinder, queue.RiverConfig{ProvidersOnly: true, RecordExecutorWait: store.RecordExecutorWait})
	if err != nil {
		return err
	}
	loop := worker.Worker{Dispatcher: river, Outbox: store, Handle: tailnet.Handle, Interval: 250 * time.Millisecond,
		Retryable: postgres.RetryableScanError}
	if connector != nil {
		principal, err := model.NewSubject(ports.SubjectID(holder), model.SubjectSystem)
		if err != nil {
			return err
		}
		processor := operations.ReceiptProcessor{Inbox: store, VerifyInTx: verifyNodeReceipt}
		loop.ProcessReceipts = func(ctx context.Context, org ports.ID) error {
			scope, err := model.NewTenantScope(principal, work.ScopeOrganization, model.ScopeRef{InstallationID: installation, OrganizationID: org})
			if err != nil {
				return err
			}
			return drainReceiptInbox(ctx, processor, scope)
		}
		slog.InfoContext(ctx, "signed edge connector dispatch enabled")
	}
	run := loop.Run
	if connector != nil {
		run = func(ctx context.Context) error { return connector.reconcile(ctx, loop.Run) }
	}
	return runWithTailnetClaims(ctx, claims, &tailnet, run)
}

func workerProviderEndpoint(pathEnv, peerEnv string) (*cpipc.Endpoint, error) {
	path, peer := os.Getenv(pathEnv), os.Getenv(peerEnv)
	if path == "" && peer == "" {
		return nil, nil
	}
	uid, err := strconv.ParseUint(peer, 10, 32)
	endpoint := cpipc.Endpoint{Path: path, PeerUID: uint32(uid)}
	if err != nil || endpoint.Validate() != nil {
		return nil, cpipc.ErrConfig
	}
	return &endpoint, nil
}

func readProviderWorkerKeys(path string) (*secrets.StorageKeyring, error) {
	var config struct {
		Active  map[ports.SecretPurpose]string
		Wrapped map[ports.SecretPurpose][]secrets.Ciphertext
	}
	raw, err := readAPISecret(path, 128<<10)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	if json.Unmarshal(raw, &config) != nil || len(config.Wrapped) == 0 {
		return nil, cpipc.ErrConfig
	}
	for purpose := range config.Wrapped {
		switch purpose {
		case "provider-cloudflare", "provider-tailscale", "connector", "tailnet-join":
		default:
			return nil, cpipc.ErrConfig
		}
	}
	public, err := secrets.NewPublicKeyring(config.Active)
	if err != nil {
		return nil, err
	}
	masterBytes, err := readAPISecret(os.Getenv("CODENAME_SECRET_MASTER_KEY_FILE"), 16<<10)
	if err != nil {
		return nil, err
	}
	defer clear(masterBytes)
	master := secretvalue.New(bytes.TrimSpace(masterBytes))
	defer master.Destroy()
	return public.Unlock(master, config.Wrapped)
}

func configuredSignedConnectors(store *postgres.Store, keys *secrets.StorageKeyring) (*signedConnectors, error) {
	path := os.Getenv("CODENAME_TUNNEL_CONNECTOR_EDGE_FILE")
	if path == "" {
		return nil, nil
	}
	body, err := readAPISecret(path, 4096)
	if err != nil {
		return nil, err
	}
	var edge connectorEdge
	if json.Unmarshal(body, &edge) != nil || edge.Organization == (work.ID{}) || edge.Group == (work.ID{}) ||
		edge.Server == (work.ID{}) || !edge.Origin.IsGlobalUnicast() || edge.Origin.IsPrivate() {
		return nil, cpipc.ErrConfig
	}
	signer, err := workerProviderEndpoint(edgeSignerSocketEnv, "CODENAME_EDGE_SIGNER_UID")
	if err != nil || signer == nil {
		return nil, cpipc.ErrConfig
	}
	relay, err := workerProviderEndpoint(edgeWorkSocketEnv, "CODENAME_EDGE_WORK_GATEWAY_UID")
	if err != nil || relay == nil {
		return nil, cpipc.ErrConfig
	}
	client, err := cpipc.NewSignerClient(*signer)
	if err != nil {
		return nil, err
	}
	publish, err := cpipc.NewEdgeWorkClient(*relay)
	if err != nil {
		return nil, err
	}
	return &signedConnectors{store: store, keys: keys, signer: client, publish: publish, edge: edge}, nil
}
