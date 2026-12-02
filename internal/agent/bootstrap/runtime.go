package bootstrap

import (
	swarmexec "github.com/codename-dev/codename/internal/adapters/swarm"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	swarmplan "github.com/codename-dev/codename/internal/runtimeplan/swarm"
)

type RuntimeComponents struct {
	Planner  runtime.RuntimePlanner
	Executor runtime.RuntimeExecutor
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
