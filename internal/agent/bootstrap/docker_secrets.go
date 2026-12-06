package bootstrap

import (
	"bytes"
	"context"
	"time"

	"github.com/codename-dev/codename/internal/agent/secretfiles"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/workcodec"
)

type runtimeSecretScope struct {
	key      work.WorkKey
	agent    work.ID
	resource work.ID
	gen      work.Generation
	scope    workcodec.BuildScope
}

type runtimeSecretKey struct {
	scope runtimeSecretScope
	ref   work.RuntimeSecret
}

type heldRuntimeSecret struct {
	fence   work.ResourceFence
	value   secretvalue.Value
	expires time.Time
	timer   *time.Timer
}

func (p *imagePullRuntime) deliverRuntimeSecret(ctx context.Context, envelope runtime.VerifiedEnvelope,
	delivery workcodec.DockerSecretDelivery) (runtime.Receipt, error) {
	resource := delivery.Resource()
	if p.node == nil {
		return rejectedPull(resource), nil
	}
	key := envelope.Key()
	key.Step = delivery.Ensure
	entry := runtimeSecretKey{scope: runtimeSecretScope{key: key, agent: envelope.Target().AgentID,
		resource: resource.ID, gen: resource.Generation, scope: delivery.Scope}, ref: delivery.Ref}
	material := secretfiles.BuildMaterial{Generation: delivery.Scope.Enrollment, KeyID: delivery.KeyID,
		Secret: delivery.Secret, Version: delivery.Ref.Version, Purpose: work.RuntimeSecretPurpose, Sealed: delivery.Sealed}
	err := p.node.OpenBuildMaterial(ctx, envelope, material, workcodec.BuildDeliveryBinding,
		func(raw []byte) error { return p.holdRuntimeSecret(entry, resource.Fence, raw) })
	if err != nil {
		return rejectedPull(resource), nil
	}
	return runtime.Receipt{Outcome: runtime.OutcomeObserved, Resource: resource}, nil
}

func (p *imagePullRuntime) holdRuntimeSecret(key runtimeSecretKey, fence work.ResourceFence, value []byte) error {
	if len(value) == 0 || len(value) > work.MaxRuntimeSecretSize || key.ref.Compat && bytes.IndexByte(value, 0) >= 0 {
		return errcode.RUN002
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.runtimeSecrets) >= 2*work.MaxRuntimeSecrets || p.runtimeSecrets[key] != nil {
		return errcode.RUN002
	}
	entry := &heldRuntimeSecret{fence: fence, value: secretvalue.New(value), expires: time.Now().Add(imagePullMaterialTTL)}
	entry.timer = time.AfterFunc(imagePullMaterialTTL, func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.runtimeSecrets[key] == entry {
			delete(p.runtimeSecrets, key)
			entry.value.Destroy()
		}
	})
	p.runtimeSecrets[key] = entry
	return nil
}

func (p *imagePullRuntime) ensureRuntimeSecrets(ctx context.Context, envelope runtime.VerifiedEnvelope,
	placement runtime.ResolvedPlacement) (runtime.Receipt, error) {
	executor, ok := p.RuntimeExecutor.(interface {
		ApplyWithRuntimeSecrets(context.Context, runtime.VerifiedEnvelope, secretvalue.Value, []runtime.DockerSecretValue) (runtime.Receipt, error)
	})
	if !ok {
		return rejectedPull(placement.Resource), nil
	}
	var credential secretvalue.Value
	if placement.Docker.Pull.Version != (work.ID{}) {
		entry := p.takeRegistryCredential(envelope, placement)
		if entry == nil {
			return rejectedPull(placement.Resource), nil
		}
		credential = entry.value
		defer credential.Destroy()
		bounded, cancel := context.WithDeadline(ctx, entry.expires)
		defer cancel()
		ctx = bounded
	}
	values, deadline := p.takeRuntimeSecrets(envelope, placement)
	if len(values) == 0 {
		return rejectedPull(placement.Resource), nil
	}
	defer func() {
		for _, value := range values {
			value.Value.Destroy()
		}
	}()
	bounded, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	if bounded.Err() != nil {
		return rejectedPull(placement.Resource), nil
	}
	return executor.ApplyWithRuntimeSecrets(bounded, envelope, credential, values)
}

func (p *imagePullRuntime) takeRuntimeSecrets(envelope runtime.VerifiedEnvelope,
	placement runtime.ResolvedPlacement) ([]runtime.DockerSecretValue, time.Time) {
	spec, resource := placement.Docker, placement.Resource
	scope := runtimeSecretScope{key: envelope.Key(), agent: envelope.Target().AgentID, resource: resource.ID, gen: resource.Generation,
		scope: workcodec.BuildScope{Project: spec.SecretScope.Project, Environment: spec.EnvironmentID, Trust: spec.SecretScope.Trust,
			Enrollment: spec.SecretScope.Enrollment}}
	p.mu.Lock()
	defer p.mu.Unlock()
	var deadline time.Time
	now := time.Now()
	for _, ref := range spec.Secrets {
		entry := p.runtimeSecrets[runtimeSecretKey{scope, ref}]
		if entry == nil || entry.fence >= resource.Fence || !now.Before(entry.expires) {
			return nil, time.Time{}
		}
		if deadline.IsZero() || entry.expires.Before(deadline) {
			deadline = entry.expires
		}
	}
	values := make([]runtime.DockerSecretValue, 0, len(spec.Secrets))
	for _, ref := range spec.Secrets {
		key := runtimeSecretKey{scope, ref}
		entry := p.runtimeSecrets[key]
		delete(p.runtimeSecrets, key)
		entry.timer.Stop()
		values = append(values, runtime.DockerSecretValue{Ref: ref, Value: entry.value})
	}
	return values, deadline
}
