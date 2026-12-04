package bootstrap

import (
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"net/netip"
	"os"
	"time"

	"github.com/codename-dev/codename/internal/adapters/buildkit"
	dockerexec "github.com/codename-dev/codename/internal/adapters/docker"
	kubeexec "github.com/codename-dev/codename/internal/adapters/kubernetes"
	"github.com/codename-dev/codename/internal/adapters/network"
	swarmexec "github.com/codename-dev/codename/internal/adapters/swarm"
	"github.com/codename-dev/codename/internal/agent/journal"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	dockerplan "github.com/codename-dev/codename/internal/runtimeplan/docker"
	kubeplan "github.com/codename-dev/codename/internal/runtimeplan/kubernetes"
	swarmplan "github.com/codename-dev/codename/internal/runtimeplan/swarm"
	"github.com/codename-dev/codename/internal/transport/egress"
	"github.com/codename-dev/codename/internal/transport/egress/probe"
)

type RuntimeComponents struct {
	builder      *buildkit.Builder
	session      *configuredSession
	connector    *edgeConnector
	Planner      runtime.RuntimePlanner
	Executor     runtime.RuntimeExecutor
	Journal      *journal.Journal
	Routes       runtime.RouteRenderer
	TunnelRoutes runtime.RouteRenderer
	Probes       runtime.DataPlaneProbe
}

func (c RuntimeComponents) Close() error {
	var result error
	for _, component := range []any{c.Executor, c.Routes, c.TunnelRoutes} {
		if closer, ok := component.(io.Closer); ok {
			result = errors.Join(result, closer.Close())
		}
	}
	if c.Journal != nil {
		result = errors.Join(result, c.Journal.Close())
	}
	return result
}

type RuntimeConfig struct {
	Role            work.AgentRole
	Builder         *BuilderRuntimeConfig
	builderOutbound buildOutbound
	builderStatus   func(bool, error)
	Target          work.TargetRef
	Installation    work.ID
	DockerSocket    string
	JournalPath     string
	DockerReadiness dockerexec.ReadinessProbe
	DockerUplink    *DockerUplinkConfig
	Edge            *EdgeRuntimeConfig
	Kubernetes      *KubernetesRuntimeConfig
}

type KubernetesRuntimeConfig struct {
	ServiceAccount kubeexec.ServiceAccount `json:"serviceAccount"`
	Routing        kubeexec.Config         `json:"routing"`
}

type DockerUplinkConfig struct {
	Address netip.Addr   `json:"address"`
	Peers   []netip.Addr `json:"peers"`
	Image   string       `json:"image"`
}

// OpenRuntime only probes the runtime bound to the enrollment, even on a node that has both.
func OpenRuntime(ctx context.Context, config RuntimeConfig) (RuntimeComponents, error) {
	if config.Role == work.RoleBuilder {
		return config.openBuilder()
	}
	if config.Builder != nil {
		return RuntimeComponents{}, errcode.AGENT001
	}
	if config.Role == work.RoleEdge {
		return config.openEdge(ctx)
	}
	open, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	factories := RuntimeFactories{}
	if config.DockerSocket != "" {
		factories.Docker = func() (RuntimeComponents, error) { return config.openDocker(open) }
	}
	if config.Kubernetes != nil {
		factories.Kubernetes = func() (RuntimeComponents, error) { return config.openKubernetes(open, ctx) }
	}
	return AssembleRuntime(config.Role, config.Target.Kind, factories)
}

func (config RuntimeConfig) openDocker(ctx context.Context) (RuntimeComponents, error) {
	var components RuntimeComponents
	options := dockerexec.Options{Readiness: config.DockerReadiness, RegistryArchive: egress.NewRegistryClient().WriteRegistryArchive}
	if uplink := config.DockerUplink; uplink != nil {
		executable, err := os.Executable()
		if err != nil {
			return RuntimeComponents{}, errcode.New(errcode.RUN002, err)
		}
		options.Uplink = &dockerexec.UplinkOptions{
			Address: uplink.Address, Peers: uplink.Peers, Image: uplink.Image, Executable: executable,
		}
	}
	if config.JournalPath != "" {
		local, err := journal.Open(ctx, config.JournalPath, config.Target.AgentID.String())
		if err != nil {
			return RuntimeComponents{}, errcode.New(errcode.AGENT002, err)
		}
		components.Journal = local
		options.Journal = local
	}
	executor, err := dockerexec.OpenUnixSocket(config.DockerSocket, config.Installation, config.Target, options)
	if err != nil {
		_ = components.Close()
		return RuntimeComponents{}, errcode.New(errcode.AGENT002, err)
	}
	components.Planner, components.Executor = dockerplan.Planner{}, executor
	caps, err := executor.Capabilities(ctx, config.Target)
	if err != nil || len(caps.Diagnostics) != 0 {
		_ = components.Close()
		if err != nil {
			return RuntimeComponents{}, errcode.New(errcode.AGENT002, err)
		}
		return RuntimeComponents{}, errcode.RUN001
	}
	return components, nil
}

// openKubernetes opens the connector within the open deadline. The connector
// then proves its cluster evidence for as long as the agent runs.
func (config RuntimeConfig) openKubernetes(open, agent context.Context) (RuntimeComponents, error) {
	routing := config.Kubernetes.Routing
	routing.Target, routing.Installation = config.Target, config.Installation
	if routing.Probe == nil {
		probes, err := network.New(probe.PrivateTCP, func(ctx context.Context, host runtime.ApprovedHostname, expect runtime.ExpectedService) (runtime.PublicProbe, error) {
			status, err := probe.PublicHTTPS(ctx, string(host), expect.Path)
			return runtime.PublicProbe{Connectivity: runtime.Connectivity{Reachable: err == nil}, TLSValid: err == nil, StatusCode: status}, err
		})
		if err != nil {
			return RuntimeComponents{}, err
		}
		routing.Probe = kubernetesConnectivity{probes}
	}
	executor, err := kubeexec.OpenServiceAccount(open, config.Kubernetes.ServiceAccount, routing)
	if err != nil {
		return RuntimeComponents{}, errcode.New(errcode.AGENT002, err)
	}
	caps, err := executor.Capabilities(open, config.Target)
	if err != nil {
		return RuntimeComponents{}, errcode.New(errcode.AGENT002, err)
	}
	if caps.Version == "" {
		return RuntimeComponents{}, errcode.RUN001
	}
	executor.ProveEvidence(agent)
	return RuntimeComponents{Planner: kubeplan.Planner{}, Executor: executor}, nil
}

// Kubernetes identifies the serving revision through the connector's Kubernetes API observations.
type kubernetesConnectivity struct{ *network.Prober }

func (p kubernetesConnectivity) ProbePublic(ctx context.Context, host runtime.ApprovedHostname, expect runtime.ExpectedService) (runtime.PublicProbe, error) {
	expect.Revision = runtime.ID{}
	return p.Prober.ProbePublic(ctx, host, expect)
}

const runtimeConfigEnv = "CODENAME_AGENT_RUNTIME_CONFIG_JSON"

type runtimeRegistration struct {
	Role           string                   `json:"role"`
	Runtime        string                   `json:"runtime"`
	InstallationID work.ID                  `json:"installationId"`
	TargetID       work.ID                  `json:"targetId"`
	AgentID        work.ID                  `json:"agentId"`
	DockerSocket   string                   `json:"dockerSocket"`
	DockerUplink   *DockerUplinkConfig      `json:"dockerUplink"`
	JournalPath    string                   `json:"journalPath"`
	Edge           *EdgeRuntimeConfig       `json:"edge"`
	Kubernetes     *KubernetesRuntimeConfig `json:"kubernetes"`
	Session        *runtimeSessionConfig    `json:"session"`
	EnrollmentFile string                   `json:"enrollmentFile"`
	Builder        *BuilderRuntimeConfig    `json:"builder"`
}

func openConfiguredRuntime(ctx context.Context) (RuntimeComponents, error) {
	raw, configured := os.LookupEnv(runtimeConfigEnv)
	if !configured {
		return RuntimeComponents{}, nil
	}
	var registration *runtimeRegistration
	if err := json.Unmarshal([]byte(raw), &registration, json.RejectUnknownMembers(true)); err != nil || registration == nil ||
		registration.InstallationID == (work.ID{}) || registration.TargetID == (work.ID{}) {
		return RuntimeComponents{}, errcode.AGENT001
	}
	if registration.EnrollmentFile != "" {
		if err := registration.loadEnrollment(); err != nil {
			return RuntimeComponents{}, err
		}
	}
	if registration.AgentID == (work.ID{}) {
		return RuntimeComponents{}, errcode.AGENT001
	}
	role := map[string]work.AgentRole{"workload": work.RoleWorkload, "cluster-connector": work.RoleClusterConnector, "edge": work.RoleEdge, "builder": work.RoleBuilder}
	kind := map[string]work.RuntimeKind{"docker": work.RuntimeDocker, "kubernetes": work.RuntimeKubernetes, "swarm": work.RuntimeSwarm}
	config := RuntimeConfig{
		Role: role[registration.Role], Installation: registration.InstallationID,
		Target:       work.TargetRef{Kind: kind[registration.Runtime], TargetID: registration.TargetID, AgentID: registration.AgentID},
		DockerSocket: registration.DockerSocket, DockerUplink: registration.DockerUplink, Kubernetes: registration.Kubernetes,
		JournalPath: registration.JournalPath, Edge: registration.Edge, Builder: registration.Builder,
	}
	if config.Role == work.RoleBuilder && (registration.Session == nil || os.Getenv(sessionConfigEnv) != "" || os.Getenv(edgeSessionConfigEnv) != "") {
		return RuntimeComponents{}, errcode.AGENT001
	}
	if registration.Session == nil {
		return OpenRuntime(ctx, config)
	}
	return OpenRuntimeSession(ctx, config, *registration.Session)
}

// RuntimeSession names the credentials and trust pins of a runtime's gateway session.
type RuntimeSession = runtimeSessionConfig

// OpenRuntimeSession opens the runtime and binds its gateway session. A
// connector proves its cluster evidence with its own ServiceAccount unless a
// caller supplies it in config; the environment registration cannot carry it.
func OpenRuntimeSession(ctx context.Context, config RuntimeConfig, session RuntimeSession) (RuntimeComponents, error) {
	components, err := OpenRuntime(ctx, config)
	if err != nil {
		return components, err
	}
	bound, err := session.bind(ctx, config, components)
	if err != nil {
		_ = components.Close()
		return RuntimeComponents{}, err
	}
	return bound, nil
}

// Serve runs the bound gateway session until it ends.
func (c RuntimeComponents) Serve(ctx context.Context, gateway string) error {
	if c.session == nil {
		return errcode.AGENT001
	}
	return c.session.run(ctx, gateway)
}

type RuntimeFactory func() (RuntimeComponents, error)

type RuntimeFactories struct {
	Docker     RuntimeFactory
	Kubernetes RuntimeFactory
}

// AssembleRuntime selects the runtime for the agent's enrolled role.
func AssembleRuntime(role work.AgentRole, kind work.RuntimeKind, factories RuntimeFactories) (RuntimeComponents, error) {
	var factory RuntimeFactory
	switch {
	case role == work.RoleWorkload && kind == work.RuntimeDocker:
		factory = factories.Docker
	case role == work.RoleClusterConnector && kind == work.RuntimeKubernetes:
		factory = factories.Kubernetes
	case role == work.RoleClusterConnector && kind == work.RuntimeSwarm:
		return RuntimeComponents{Planner: swarmplan.Planner{}, Executor: swarmexec.Executor{}}, nil
	default:
		return RuntimeComponents{}, errcode.RUN001
	}
	if factory == nil {
		return RuntimeComponents{}, errcode.RUN001
	}
	components, err := factory()
	if err != nil {
		return RuntimeComponents{}, err
	}
	if components.Planner == nil || components.Executor == nil {
		return RuntimeComponents{}, errcode.RUN002
	}
	return components, nil
}
