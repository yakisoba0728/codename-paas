package bootstrap

import (
	"context"
	"io"
	"path/filepath"
	"sync"
	"time"

	"github.com/codename-dev/codename/internal/agent/secretfiles"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/workcodec"
)

const imagePullMaterialTTL = 120 * time.Second

type pullCredentialKey struct {
	work       work.WorkKey
	agent      work.ID
	resource   work.ID
	generation work.Generation
	scope      workcodec.BuildScope
	image      work.Digest
}

type pullCredential struct {
	version work.ID
	value   secretvalue.Value
	expires time.Time
	timer   *time.Timer
}

type imagePullRuntime struct {
	runtime.RuntimeExecutor
	node           *secretfiles.Node
	mu             sync.Mutex
	secrets        map[pullCredentialKey]*pullCredential
	runtimeSecrets map[runtimeSecretKey]*heldRuntimeSecret
}

func newImagePullRuntime(executor runtime.RuntimeExecutor, identity secretfiles.Identity,
	returnDirectory string, returned []byte) (*imagePullRuntime, error) {
	pulls := &imagePullRuntime{RuntimeExecutor: executor, secrets: make(map[pullCredentialKey]*pullCredential),
		runtimeSecrets: make(map[runtimeSecretKey]*heldRuntimeSecret)}
	scalar := returned
	if len(scalar) == 0 && identity.EnrollmentGeneration == 1 && returnDirectory != "" {
		var state enrollmentState
		found, err := readReturnState(filepath.Join(returnDirectory, "enrollment.json"), &state)
		defer clear(state.SealingKey)
		if err != nil {
			return nil, errcode.AGENT001
		}
		if found {
			scalar = state.SealingKey
		}
	}
	if len(scalar) == 0 {
		return pulls, nil
	}
	key, public, err := secretfiles.ScalarIdentity(scalar)
	if err != nil {
		return nil, errcode.AGENT001
	}
	defer key.Destroy()
	node, err := secretfiles.NewNode(identity, public, key)
	if err != nil {
		return nil, errcode.AGENT001
	}
	pulls.node = node
	return pulls, nil
}

func (p *imagePullRuntime) release() {
	if p.node != nil {
		p.node.Revoke()
	}
	p.clear()
}

func (p *imagePullRuntime) Apply(ctx context.Context, envelope runtime.VerifiedEnvelope) (runtime.Receipt, error) {
	switch action := envelope.Action().(type) {
	case workcodec.ImagePullDelivery:
		return p.deliver(ctx, envelope, action)
	case workcodec.DockerSecretDelivery:
		return p.deliverRuntimeSecret(ctx, envelope, action)
	case runtime.DockerAction:
		if placement := action.Placement(); len(placement.Docker.Secrets) != 0 {
			return p.ensureRuntimeSecrets(ctx, envelope, placement)
		} else if placement.Docker.Pull.Version != (work.ID{}) {
			return p.ensure(ctx, envelope, placement)
		}
	}
	return p.RuntimeExecutor.Apply(ctx, envelope)
}

func (p *imagePullRuntime) deliver(ctx context.Context, envelope runtime.VerifiedEnvelope, delivery workcodec.ImagePullDelivery) (runtime.Receipt, error) {
	key, resource := envelope.Key(), delivery.Resource()
	if p.node == nil {
		return rejectedPull(resource), nil
	}
	key.Step = delivery.EnsureStep
	slot := pullCredentialKey{key, envelope.Target().AgentID, resource.ID, resource.Generation, delivery.Scope, delivery.Image}
	material := secretfiles.BuildMaterial{Generation: delivery.Scope.Enrollment, KeyID: delivery.KeyID,
		Secret: delivery.Secret, Version: delivery.Version, Purpose: workcodec.RegistryPullPurpose, Sealed: delivery.Sealed}
	err := p.node.OpenBuildMaterial(ctx, envelope, material, workcodec.BuildDeliveryBinding,
		func(raw []byte) error { return p.hold(slot, delivery.Version, raw) })
	if err != nil {
		return rejectedPull(resource), nil
	}
	return runtime.Receipt{Outcome: runtime.OutcomeObserved, Resource: resource}, nil
}

func (p *imagePullRuntime) hold(slot pullCredentialKey, version work.ID, raw []byte) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, err := validate.ParseRegistryCredential(raw); err != nil || len(p.secrets) >= 64 || p.secrets[slot] != nil {
		return errcode.RUN002
	}
	entry := &pullCredential{version: version, value: secretvalue.New(raw), expires: time.Now().Add(imagePullMaterialTTL)}
	entry.timer = time.AfterFunc(imagePullMaterialTTL, func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.secrets[slot] == entry {
			delete(p.secrets, slot)
			entry.value.Destroy()
		}
	})
	p.secrets[slot] = entry
	return nil
}

func (p *imagePullRuntime) ensure(ctx context.Context, envelope runtime.VerifiedEnvelope, placement runtime.ResolvedPlacement) (runtime.Receipt, error) {
	entry := p.takeRegistryCredential(envelope, placement)
	if entry == nil {
		return rejectedPull(placement.Resource), nil
	}
	defer entry.value.Destroy()
	executor, ok := p.RuntimeExecutor.(interface {
		ApplyWithRegistryCredential(context.Context, runtime.VerifiedEnvelope, secretvalue.Value) (runtime.Receipt, error)
	})
	if !ok {
		return rejectedPull(placement.Resource), nil
	}
	bounded, cancel := context.WithDeadline(ctx, entry.expires)
	defer cancel()
	if bounded.Err() != nil {
		return rejectedPull(placement.Resource), nil
	}
	return executor.ApplyWithRegistryCredential(bounded, envelope, entry.value)
}

func (p *imagePullRuntime) takeRegistryCredential(envelope runtime.VerifiedEnvelope, placement runtime.ResolvedPlacement) *pullCredential {
	signed := placement.Docker.Pull
	slot := pullCredentialKey{envelope.Key(), envelope.Target().AgentID, placement.Resource.ID, placement.Resource.Generation,
		workcodec.BuildScope{Project: signed.Project, Environment: placement.Docker.EnvironmentID, Trust: signed.Trust, Enrollment: signed.Enrollment},
		signed.ImageReference}
	return p.take(slot, signed.Version)
}

func (p *imagePullRuntime) take(slot pullCredentialKey, version work.ID) *pullCredential {
	p.mu.Lock()
	defer p.mu.Unlock()
	entry := p.secrets[slot]
	if entry == nil || entry.version != version {
		return nil
	}
	delete(p.secrets, slot)
	entry.timer.Stop()
	if !time.Now().Before(entry.expires) {
		entry.value.Destroy()
		return nil
	}
	return entry
}

func rejectedPull(resource work.ResourceRef) runtime.Receipt {
	return runtime.Receipt{Outcome: runtime.OutcomeRejected, Resource: resource, Code: string(errcode.RUN002)}
}

func (p *imagePullRuntime) sessionScope(ready func(context.Context) error) (func(context.Context) error, func()) {
	if p == nil {
		return ready, func() {}
	}
	active := false
	return func(ctx context.Context) error {
			if err := ready(ctx); err != nil {
				return err
			}
			active = true
			return nil
		}, func() {
			if active {
				p.clear()
			}
		}
}

func (p *imagePullRuntime) clear() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for slot, entry := range p.secrets {
		entry.timer.Stop()
		entry.value.Destroy()
		delete(p.secrets, slot)
	}
	for key, entry := range p.runtimeSecrets {
		entry.timer.Stop()
		entry.value.Destroy()
		delete(p.runtimeSecrets, key)
	}
}

func (p *imagePullRuntime) Close() error {
	p.release()
	closer, _ := p.RuntimeExecutor.(io.Closer)
	if closer == nil {
		return nil
	}
	return closer.Close()
}
