// Package docker executes verified Docker work against one node's Engine.
package docker

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/moby/moby/client"
)

type Executor struct {
	engine       *client.Client
	installation work.ID
	target       work.TargetRef
	mu           sync.Mutex
}

var _ runtime.RuntimeExecutor = (*Executor)(nil)

func OpenUnixSocket(path string, installation work.ID, target work.TargetRef) (*Executor, error) {
	if !filepath.IsAbs(path) {
		return nil, policy()
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSocket == 0 {
		return nil, policy()
	}
	engine, err := client.New(client.WithHost("unix://" + path))
	if err != nil {
		return nil, err
	}
	executor, err := New(engine, installation, target)
	if err != nil {
		_ = engine.Close()
		return nil, err
	}
	return executor, nil
}

func (e *Executor) Close() error { return e.engine.Close() }

// New binds one executor to the local Engine and to the enrolled target.
func New(engine *client.Client, installation work.ID, target work.TargetRef) (*Executor, error) {
	if engine == nil || !strings.HasPrefix(engine.DaemonHost(), "unix://") || installation == (work.ID{}) || target.Kind != work.RuntimeDocker ||
		target.TargetID == (work.ID{}) || target.AgentID == (work.ID{}) {
		return nil, policy()
	}
	return &Executor{engine: engine, installation: installation, target: target}, nil
}

func (e *Executor) Capabilities(ctx context.Context, target work.TargetRef) (runtime.CapabilitySet, error) {
	if target != e.target {
		return runtime.CapabilitySet{}, policy()
	}
	version, err := e.engine.ServerVersion(ctx, client.ServerVersionOptions{})
	if err != nil {
		return runtime.CapabilitySet{}, unknown(ctx)
	}
	caps := runtime.CapabilitySet{Runtime: work.RuntimeDocker, Version: version.Version, APIVersion: e.engine.ClientVersion()}
	if version.Os != "linux" || !strings.HasPrefix(version.Version, "29.") {
		caps.Diagnostics = runtime.Diagnostics{{Code: string(errcode.RUN001), Field: "engine"}}
	}
	return caps, nil
}

func (e *Executor) Apply(ctx context.Context, envelope runtime.VerifiedEnvelope) (runtime.Receipt, error) {
	action, ok := envelope.Action().(runtime.DockerAction)
	if !ok || action.Kind() == 0 || envelope.Target() != e.target {
		return receipt(work.ResourceRef{}, policy())
	}
	input := action.Placement()
	key := envelope.Key()
	if input.Target != e.target || key.InstallationID != e.installation ||
		key.InstallationID != input.Docker.InstallationID || key.OrganizationID != input.Docker.OrganizationID {
		return receipt(input.Resource, policy())
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	return receipt(input.Resource, e.apply(ctx, input))
}

func (e *Executor) apply(ctx context.Context, input runtime.ResolvedPlacement) error {
	caps, err := e.Capabilities(ctx, e.target)
	if err != nil {
		return err
	}
	if len(caps.Diagnostics) != 0 {
		return errcode.RUN001
	}
	owned, err := e.ownedReplicas(ctx, input.Resource.ID)
	if err != nil {
		return err
	}
	if err = checkReplicas(owned, input); err != nil {
		return err
	}
	switch input.Docker.Operation {
	case runtime.DockerEnsure:
		return e.ensureRevision(ctx, input)
	case runtime.DockerStop, runtime.DockerRetire:
		return e.retire(ctx, input)
	case runtime.DockerRemoveNetwork:
		return e.removeNetwork(ctx, input)
	case runtime.DockerRemoveVolume:
		return e.removeVolume(ctx, input, input.Docker.Volumes[0])
	default:
		return errcode.RUN001
	}
}

func receipt(resource work.ResourceRef, err error) (runtime.Receipt, error) {
	result := runtime.Receipt{Resource: resource}
	if err == nil {
		result.Outcome = runtime.OutcomeObserved
		result.ObservedAt = time.Now()
		return result, nil
	}
	result.Outcome = runtime.OutcomeUnknown
	result.Code = string(errcode.WORK002)
	var failure errcode.Code
	if errors.As(err, &failure) {
		result.Code = string(failure)
		if failure != errcode.WORK002 {
			result.Outcome = runtime.OutcomeRejected
		}
	}
	return result, err
}

func policy() error { return errcode.RUN002 }

func conflict() error { return errcode.RES002 }

func unknown(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return errcode.WORK002
}
