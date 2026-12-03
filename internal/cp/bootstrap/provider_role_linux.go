//go:build linux

package bootstrap

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/codename-dev/codename/internal/adapters/cloudflared"
	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/queue"
	"github.com/codename-dev/codename/internal/adapters/secrets"
	"github.com/codename-dev/codename/internal/cp/worker"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/transport/cpipc"
	"github.com/codename-dev/codename/internal/transport/egress"
)

func runWorkerWithProviders(ctx context.Context, output io.Writer, primary func(context.Context) int) int {
	keysPath, edgePath := os.Getenv(providerWorkerKeysEnv), os.Getenv(cloudflaredEdgeEnv)
	if keysPath == "" && edgePath == "" {
		return primary(ctx)
	}
	run, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan int, 1)
	go func() {
		done <- primary(run)
		cancel()
	}()
	err := serveProviderWorker(run, keysPath, edgePath)
	cancel()
	status := <-done
	if err != nil && ctx.Err() == nil && !errors.Is(err, context.Canceled) {
		_, _ = io.WriteString(output, "provider worker startup or serving failed\n")
		return 1
	}
	return status
}

func serveProviderWorker(ctx context.Context, keysPath, edgePath string) error {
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
	return runProviderQueue(ctx, store, installation, holder, keysPath, edgePath)
}

func runProviderQueue(ctx context.Context, store *postgres.Store, installation, holder ports.ID, keysPath, edgePath string) error {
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
	tunnels, closeTunnels, err := localTunnelWorker(ctx, store, installation, holder, keys, edgePath, intake)
	if err != nil {
		return err
	}
	defer closeTunnels()
	outbound := egress.New()
	accounts := ProviderAccountWorker{Store: store, Installation: installation, Holder: holder,
		Keys: keys, Egress: outbound, Activate: intake.ActivateProviderAccount, Next: tunnels.Handle}
	tailnet := TailnetWorker{Store: store, Installation: installation, Holder: holder, Next: accounts.Handle,
		TailnetWorkerDependencies: TailnetWorkerDependencies{Keys: keys, Egress: outbound, Materials: intake}}
	claims, err := workerProviderEndpoint("CODENAME_TAILNET_CLAIM_SOCKET", "CODENAME_TAILNET_CLAIM_API_UID")
	if err != nil {
		return err
	}
	river, err := queue.NewRiver(store.QueuePool(), store.DispatchBinder, queue.RiverConfig{ProvidersOnly: true})
	if err != nil {
		return err
	}
	loop := worker.Worker{Dispatcher: river, Outbox: store, Handle: tailnet.Handle, Interval: 250 * time.Millisecond}
	return runWithTailnetClaims(ctx, claims, &tailnet, loop.Run)
}

func localTunnelWorker(ctx context.Context, store *postgres.Store, installation, holder ports.ID, keys *secrets.StorageKeyring,
	edgePath string, intake *cpipc.MaterialClient) (TunnelWorker, func(), error) {
	tunnels := TunnelWorker{Store: store, Installation: installation, Holder: holder}
	if edgePath == "" {
		return tunnels, func() {}, nil
	}
	edge, err := readCloudflaredEdge(edgePath)
	if err != nil {
		return TunnelWorker{}, nil, err
	}
	raw, err := readAPISecret(os.Getenv("CODENAME_TUNNEL_ROTATION_KEY_FILE"), 32)
	if err != nil {
		return TunnelWorker{}, nil, err
	}
	defer clear(raw)
	if len(raw) != 32 {
		return TunnelWorker{}, nil, cpipc.ErrConfig
	}
	agent, err := openCloudflaredAgent()
	if err != nil {
		return TunnelWorker{}, nil, err
	}
	runtime := cloudflaredRuntime{store: store, keys: keys, agent: agent, installation: installation, edge: edge}
	check, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if _, err := agent.Run(check, runtime.request(agentwire.CloudflaredCheck, postgres.TunnelWork{})); err != nil {
		return TunnelWorker{}, nil, err
	}
	rotation := secretvalue.New(raw)
	tunnels.TunnelWorkerDependencies = TunnelWorkerDependencies{Keys: keys, RotationKey: rotation, Egress: egress.New(),
		Connectors: runtime, Materials: intake, Finalizer: intake}
	return tunnels, rotation.Destroy, nil
}

func openCloudflaredAgent() (cloudflared.Agent, error) {
	path := os.Getenv("CODENAME_CLOUDFLARED_AGENT_BINARY")
	if path == "" {
		path = "/usr/local/bin/codename-agent"
	}
	return cloudflared.OpenAgent(path)
}

func readCloudflaredEdge(path string) (cloudflaredEdge, error) {
	var edge cloudflaredEdge
	raw, err := readAPISecret(path, 8192)
	if err != nil {
		return edge, err
	}
	if json.Unmarshal(raw, &edge) != nil || edge.Organization == (ports.ID{}) || edge.Group == (ports.ID{}) ||
		edge.Server == (ports.ID{}) || !edge.Origin.IsGlobalUnicast() || edge.Origin.Is4In6() || edge.Origin.Zone() != "" {
		return edge, errcode.REQ006
	}
	return edge, nil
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
