// Package docker executes verified Docker work against one node's Engine.
package docker

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/moby/moby/client"
)

type Executor struct {
	engine          *client.Client
	installation    work.ID
	target          work.TargetRef
	stateDir        string
	appliedReader   AppliedReader
	readiness       ReadinessProbe
	uplink          *UplinkOptions
	registryArchive RegistryArchive
}

// AppliedReader supplies the node journal's committed resource state.
type AppliedReader interface {
	LastApplied(context.Context, work.ID) (runtime.AppliedResource, error)
}

type ReadinessProbe func(context.Context, runtime.DockerReplica) (runtime.PublicProbe, error)

// RegistryArchive writes a verified image archive for the exact approved reference.
type RegistryArchive func(context.Context, io.Writer, string, secretvalue.Value) error

type Options struct {
	Journal         AppliedReader
	Readiness       ReadinessProbe
	Uplink          *UplinkOptions
	RegistryArchive RegistryArchive
}

var _ runtime.RuntimeExecutor = (*Executor)(nil)

func OpenUnixSocket(path string, installation work.ID, target work.TargetRef, options ...Options) (*Executor, error) {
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
	executor, err := New(engine, installation, target, options...)
	if err != nil {
		_ = engine.Close()
		return nil, err
	}
	return executor, nil
}

func (e *Executor) Close() error { return e.engine.Close() }

// New binds one executor to the local Engine and to the enrolled target.
func New(engine *client.Client, installation work.ID, target work.TargetRef, options ...Options) (*Executor, error) {
	if len(options) > 1 || engine == nil || !strings.HasPrefix(engine.DaemonHost(), "unix://") || installation == (work.ID{}) || target.Kind != work.RuntimeDocker ||
		target.TargetID == (work.ID{}) || target.AgentID == (work.ID{}) {
		return nil, policy()
	}
	dir, err := stateDirectory(strings.TrimPrefix(engine.DaemonHost(), "unix://"))
	if err != nil {
		return nil, err
	}
	executor := &Executor{engine: engine, installation: installation, target: target, stateDir: dir}
	if len(options) != 0 {
		executor.appliedReader = options[0].Journal
		executor.readiness = options[0].Readiness
		executor.registryArchive = options[0].RegistryArchive
		if options[0].Uplink != nil {
			config, err := options[0].Uplink.validated()
			if err != nil {
				return nil, err
			}
			executor.uplink = &config
		}
	}
	return executor, nil
}

func (e *Executor) Capabilities(ctx context.Context, target work.TargetRef) (runtime.CapabilitySet, error) {
	if err := e.checkTarget(target); err != nil {
		return runtime.CapabilitySet{}, err
	}
	version, err := e.engine.ServerVersion(ctx, client.ServerVersionOptions{})
	if err != nil {
		return runtime.CapabilitySet{}, unknown(ctx)
	}
	caps := runtime.CapabilitySet{Runtime: work.RuntimeDocker, Version: version.Version, APIVersion: e.engine.ClientVersion()}
	if version.Os != "linux" || !supportedAPI(caps.APIVersion) || !supportedAPI(version.APIVersion) {
		caps.Diagnostics = runtime.Diagnostics{{Code: string(errcode.RUN001), Field: "engine"}}
	} else {
		caps.Restart = true
	}
	return caps, nil
}

func supportedAPI(version string) bool {
	major, minor, ok := strings.Cut(version, ".")
	number, err := strconv.ParseUint(minor, 10, 16)
	return ok && major == "1" && err == nil && number >= 57
}

func (e *Executor) checkTarget(target work.TargetRef) error {
	if target.Kind != work.RuntimeDocker {
		return errcode.RUN001
	}
	if target != e.target {
		return errcode.RES001
	}
	return nil
}

func (e *Executor) Apply(ctx context.Context, envelope runtime.VerifiedEnvelope) (runtime.Receipt, error) {
	return e.applyWork(ctx, envelope, secretvalue.Value{}, nil)
}

func (e *Executor) ApplyWithRegistryCredential(ctx context.Context, envelope runtime.VerifiedEnvelope,
	credential secretvalue.Value) (runtime.Receipt, error) {
	return e.applyWork(ctx, envelope, credential, nil)
}

func (e *Executor) ApplyWithRuntimeSecrets(ctx context.Context, envelope runtime.VerifiedEnvelope,
	credential secretvalue.Value, values []runtime.DockerSecretValue) (runtime.Receipt, error) {
	return e.applyWork(ctx, envelope, credential, values)
}

func (e *Executor) applyWork(ctx context.Context, envelope runtime.VerifiedEnvelope, credential secretvalue.Value,
	values []runtime.DockerSecretValue) (runtime.Receipt, error) {
	if envelope.Action() == nil {
		return receipt(work.ResourceRef{}, policy())
	}
	if envelope.Target().Kind != work.RuntimeDocker {
		return receipt(work.ResourceRef{}, errcode.RUN001)
	}
	if envelope.Target() != e.target {
		return receipt(work.ResourceRef{}, errcode.AGENT003)
	}
	action, ok := envelope.Action().(runtime.DockerAction)
	if !ok || action.Kind() == 0 {
		return receipt(work.ResourceRef{}, errcode.RUN001)
	}
	input := action.Placement()
	if (credential != (secretvalue.Value{})) != (input.Docker.Pull.Version != (work.ID{})) ||
		!matchesRuntimeSecretValues(input.Docker.Secrets, values) {
		return receipt(input.Resource, errcode.RUN002)
	}
	key := envelope.Key()
	if input.Target != e.target {
		return receipt(input.Resource, errcode.AGENT003)
	}
	if key.InstallationID != e.installation || key.InstallationID != input.Docker.InstallationID ||
		key.OrganizationID != input.Docker.OrganizationID {
		return receipt(input.Resource, policy())
	}

	root, lock, err := e.lock(ctx)
	if err != nil {
		return receipt(input.Resource, err)
	}
	defer func() { _ = root.Close(); _ = lock.Close() }()
	if err := e.apply(ctx, root, input, credential, values); err != nil {
		return receipt(input.Resource, err)
	}
	if e.appliedReader == nil {
		return receipt(input.Resource, e.recordApplied(root, input, envelope))
	}
	return receipt(input.Resource, nil)
}

func (e *Executor) apply(ctx context.Context, root *os.Root, input runtime.ResolvedPlacement, credential secretvalue.Value,
	values []runtime.DockerSecretValue) error {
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
	if err := e.recordFence(root, input); err != nil {
		return err
	}
	switch input.Docker.Operation {
	case runtime.DockerEnsure:
		applied, err := e.applied(ctx, root, input.Resource.ID)
		if err != nil {
			return err
		}
		return e.ensureRevision(ctx, input, applied, credential, values)
	case runtime.DockerRetire:
		return e.retire(ctx, input)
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
	failure := errcode.Of(err)
	result.Outcome = runtime.OutcomeRejected
	if failure == errcode.WORK002 {
		result.Outcome = runtime.OutcomeUnknown
	}
	result.Code = string(failure)
	return result, err
}

func policy() error { return errcode.RUN002 }

func conflict() error { return errcode.RES002 }

func unknown(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return errcode.New(errcode.WORK002, err)
	}
	return errcode.WORK002
}
