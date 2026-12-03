package bootstrap

import (
	"context"
	"encoding/json/v2"
	"io"
	"os"
	"time"

	dockerexec "github.com/codename-dev/codename/internal/adapters/docker"
	kubeexec "github.com/codename-dev/codename/internal/adapters/kubernetes"
	swarmexec "github.com/codename-dev/codename/internal/adapters/swarm"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	dockerplan "github.com/codename-dev/codename/internal/runtimeplan/docker"
	kubeplan "github.com/codename-dev/codename/internal/runtimeplan/kubernetes"
	swarmplan "github.com/codename-dev/codename/internal/runtimeplan/swarm"
)

type RuntimeComponents struct {
	Planner  runtime.RuntimePlanner
	Executor runtime.RuntimeExecutor
}

func (c RuntimeComponents) Close() error {
	if closer, ok := c.Executor.(io.Closer); ok {
		return closer.Close()
	}
	return nil
}

type RuntimeConfig struct {
	Role         work.AgentRole
	Target       work.TargetRef
	Installation work.ID
	DockerSocket string
	Kubernetes   *KubernetesRuntimeConfig
}

type KubernetesRuntimeConfig struct {
	ServiceAccount kubeexec.ServiceAccount `json:"serviceAccount"`
	Routing        kubeexec.Config         `json:"routing"`
}

// OpenRuntime only probes the runtime bound to the enrollment, even on a node that has both.
func OpenRuntime(ctx context.Context, config RuntimeConfig) (RuntimeComponents, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	factories := RuntimeFactories{}
	if config.DockerSocket != "" {
		factories.Docker = func() (RuntimeComponents, error) { return config.openDocker(ctx) }
	}
	if config.Kubernetes != nil {
		factories.Kubernetes = func() (RuntimeComponents, error) { return config.openKubernetes(ctx) }
	}
	return AssembleRuntime(config.Role, config.Target.Kind, factories)
}

func (config RuntimeConfig) openDocker(ctx context.Context) (RuntimeComponents, error) {
	executor, err := dockerexec.OpenUnixSocket(config.DockerSocket, config.Installation, config.Target)
	if err != nil {
		return RuntimeComponents{}, errcode.New(errcode.AGENT002, err)
	}
	caps, err := executor.Capabilities(ctx, config.Target)
	if err != nil || len(caps.Diagnostics) != 0 {
		_ = executor.Close()
		if err != nil {
			return RuntimeComponents{}, errcode.New(errcode.AGENT002, err)
		}
		return RuntimeComponents{}, errcode.RUN001
	}
	return RuntimeComponents{Planner: dockerplan.Planner{}, Executor: executor}, nil
}

func (config RuntimeConfig) openKubernetes(ctx context.Context) (RuntimeComponents, error) {
	routing := config.Kubernetes.Routing
	routing.Target, routing.Installation = config.Target, config.Installation
	executor, err := kubeexec.OpenServiceAccount(ctx, config.Kubernetes.ServiceAccount, routing)
	if err != nil {
		return RuntimeComponents{}, errcode.New(errcode.AGENT002, err)
	}
	caps, err := executor.Capabilities(ctx, config.Target)
	if err != nil {
		return RuntimeComponents{}, errcode.New(errcode.AGENT002, err)
	}
	if caps.Version == "" {
		return RuntimeComponents{}, errcode.RUN001
	}
	return RuntimeComponents{Planner: kubeplan.Planner{}, Executor: executor}, nil
}

const runtimeConfigEnv = "CODENAME_AGENT_RUNTIME_CONFIG_JSON"

type runtimeRegistration struct {
	Role           string                   `json:"role"`
	Runtime        string                   `json:"runtime"`
	InstallationID work.ID                  `json:"installationId"`
	TargetID       work.ID                  `json:"targetId"`
	AgentID        work.ID                  `json:"agentId"`
	DockerSocket   string                   `json:"dockerSocket"`
	Kubernetes     *KubernetesRuntimeConfig `json:"kubernetes"`
}

func openConfiguredRuntime(ctx context.Context) (RuntimeComponents, error) {
	raw, configured := os.LookupEnv(runtimeConfigEnv)
	if !configured {
		return RuntimeComponents{}, nil
	}
	var registration *runtimeRegistration
	if err := json.Unmarshal([]byte(raw), &registration, json.RejectUnknownMembers(true)); err != nil || registration == nil ||
		registration.InstallationID == (work.ID{}) || registration.TargetID == (work.ID{}) || registration.AgentID == (work.ID{}) {
		return RuntimeComponents{}, errcode.AGENT001
	}
	role := map[string]work.AgentRole{"workload": work.RoleWorkload, "cluster-connector": work.RoleClusterConnector}
	kind := map[string]work.RuntimeKind{"docker": work.RuntimeDocker, "kubernetes": work.RuntimeKubernetes, "swarm": work.RuntimeSwarm}
	return OpenRuntime(ctx, RuntimeConfig{
		Role: role[registration.Role], Installation: registration.InstallationID,
		Target:       work.TargetRef{Kind: kind[registration.Runtime], TargetID: registration.TargetID, AgentID: registration.AgentID},
		DockerSocket: registration.DockerSocket, Kubernetes: registration.Kubernetes,
	})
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
