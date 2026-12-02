package runtimeconformance

import (
	"testing"

	"github.com/codename-dev/codename/internal/agent/bootstrap"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

func TestAssembleRuntimeSelectsOneFactory(t *testing.T) {
	for _, cell := range []struct {
		name string
		role work.AgentRole
		kind work.RuntimeKind
		code errcode.Code
	}{
		{"docker", work.RoleWorkload, work.RuntimeDocker, ""},
		{"kubernetes", work.RoleClusterConnector, work.RuntimeKubernetes, ""},
		{"swarm", work.RoleClusterConnector, work.RuntimeSwarm, ""},
		{"edge", work.RoleEdge, work.RuntimeDocker, errcode.RUN001},
		{"builder", work.RoleBuilder, work.RuntimeDocker, errcode.RUN001},
		{"workload-kubernetes", work.RoleWorkload, work.RuntimeKubernetes, errcode.RUN001},
		{"connector-docker", work.RoleClusterConnector, work.RuntimeDocker, errcode.RUN001},
		{"workload-swarm", work.RoleWorkload, work.RuntimeSwarm, errcode.RUN001},
		{"unknown-runtime", work.RoleClusterConnector, 0, errcode.RUN001},
		{"unknown-role", 0, work.RuntimeDocker, errcode.RUN001},
	} {
		t.Run(cell.name, func(t *testing.T) {
			var calls []work.RuntimeKind
			factories := runtimeFactories(&calls)
			components, err := bootstrap.AssembleRuntime(cell.role, cell.kind, factories)
			if cell.code != "" {
				checkCode(t, err, cell.code)
				if len(calls) != 0 || components != (bootstrap.RuntimeComponents{}) {
					t.Fatalf("invalid selection initialized components: %v", calls)
				}
				return
			}
			if err != nil || components.Planner == nil || components.Executor == nil {
				t.Fatalf("runtime assembly = %+v, %v", components, err)
			}
			checkSelectedFactory(t, cell.kind, calls)
		})
	}
}

func runtimeFactories(calls *[]work.RuntimeKind) bootstrap.RuntimeFactories {
	factory := func(kind work.RuntimeKind) bootstrap.RuntimeFactory {
		return func() (bootstrap.RuntimeComponents, error) {
			*calls = append(*calls, kind)
			return bootstrap.RuntimeComponents{Planner: plannerDouble{}, Executor: runtime.RuntimeExecutorStub{}}, nil
		}
	}
	return bootstrap.RuntimeFactories{Docker: factory(work.RuntimeDocker), Kubernetes: factory(work.RuntimeKubernetes)}
}

func checkSelectedFactory(t *testing.T, kind work.RuntimeKind, calls []work.RuntimeKind) {
	t.Helper()
	if kind == work.RuntimeSwarm {
		if len(calls) != 0 {
			t.Fatalf("Swarm opened another runtime: %v", calls)
		}
		return
	}
	if len(calls) != 1 || calls[0] != kind {
		t.Fatalf("called runtimes = %v; want only %v", calls, kind)
	}
}

func TestAssembleRuntimeFactoryErrors(t *testing.T) {
	for _, example := range []struct {
		name    string
		factory bootstrap.RuntimeFactory
		code    errcode.Code
	}{
		{"not-installed", nil, errcode.RUN001},
		{"initialization-failed", func() (bootstrap.RuntimeComponents, error) {
			return bootstrap.RuntimeComponents{Planner: plannerDouble{}}, errcode.AGENT002
		}, errcode.AGENT002},
		{"missing-executor", func() (bootstrap.RuntimeComponents, error) {
			return bootstrap.RuntimeComponents{Planner: plannerDouble{}}, nil
		}, errcode.RUN002},
		{"missing-planner", func() (bootstrap.RuntimeComponents, error) {
			return bootstrap.RuntimeComponents{Executor: runtime.RuntimeExecutorStub{}}, nil
		}, errcode.RUN002},
	} {
		t.Run(example.name, func(t *testing.T) {
			components, err := bootstrap.AssembleRuntime(work.RoleWorkload, work.RuntimeDocker, bootstrap.RuntimeFactories{
				Docker: example.factory,
			})
			checkCode(t, err, example.code)
			if components != (bootstrap.RuntimeComponents{}) {
				t.Fatalf("failed runtime assembly returned components: %+v", components)
			}
		})
	}
}
