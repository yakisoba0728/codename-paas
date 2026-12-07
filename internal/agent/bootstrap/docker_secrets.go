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
	fence    work.ResourceFence
	envelope runtime.VerifiedEnvelope
	expires  time.Time
	timer    *time.Timer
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
	err := p.openRuntimeSecret(ctx, envelope, delivery, func(raw []byte) error {
		if len(raw) == 0 || len(raw) > work.MaxRuntimeSecretSize || delivery.Ref.Compat && bytes.IndexByte(raw, 0) >= 0 {
			return errcode.RUN002
		}
		return p.holdRuntimeSecret(entry, resource.Fence, envelope)
	})
	if err != nil {
		return rejectedPull(resource), nil
	}
	return runtime.Receipt{Outcome: runtime.OutcomeObserved, Resource: resource}, nil
}

func (p *imagePullRuntime) openRuntimeSecret(ctx context.Context, envelope runtime.VerifiedEnvelope,
	delivery workcodec.DockerSecretDelivery, use func([]byte) error) error {
	material := secretfiles.BuildMaterial{Generation: delivery.Scope.Enrollment, KeyID: delivery.KeyID,
		Secret: delivery.Secret, Version: delivery.Ref.Version, Purpose: work.RuntimeSecretPurpose, Sealed: delivery.Sealed}
	return p.node.OpenBuildMaterial(ctx, envelope, material, workcodec.BuildDeliveryBinding, use)
}

func (p *imagePullRuntime) holdRuntimeSecret(key runtimeSecretKey, fence work.ResourceFence, envelope runtime.VerifiedEnvelope) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.dropSupersededRuntimeSecretsLocked(key.scope)
	prior := p.runtimeSecrets[key]
	if prior == nil && len(p.runtimeSecrets) >= 2*work.MaxRuntimeSecrets || prior != nil && prior.fence >= fence {
		return errcode.RUN002
	}
	if prior != nil {
		prior.timer.Stop()
	}
	// Keep the authenticated envelope, including its sealed input. Opening the
	// last input need not precede the plaintext expiry of the first input.
	entry := &heldRuntimeSecret{fence: fence, envelope: envelope, expires: time.Now().Add(work.RuntimeSecretStagingTTL)}
	entry.timer = time.AfterFunc(work.RuntimeSecretStagingTTL, func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.runtimeSecrets[key] == entry {
			delete(p.runtimeSecrets, key)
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
	staged := p.takeRuntimeSecrets(envelope, placement)
	if len(staged) == 0 || p.node == nil {
		return rejectedPull(placement.Resource), nil
	}
	bounded, cancel := context.WithTimeout(ctx, imagePullMaterialTTL)
	defer cancel()
	values := make([]runtime.DockerSecretValue, 0, len(staged))
	defer func() {
		for _, value := range values {
			value.Value.Destroy()
		}
	}()
	for _, entry := range staged {
		delivery := entry.envelope.Action().(workcodec.DockerSecretDelivery)
		if err := p.openRuntimeSecret(bounded, entry.envelope, delivery, func(raw []byte) error {
			values = append(values, runtime.DockerSecretValue{Ref: delivery.Ref, Value: secretvalue.New(raw)})
			return nil
		}); err != nil {
			return rejectedPull(placement.Resource), nil
		}
	}
	if bounded.Err() != nil {
		return rejectedPull(placement.Resource), nil
	}
	return executor.ApplyWithRuntimeSecrets(bounded, envelope, credential, values)
}

func (p *imagePullRuntime) takeRuntimeSecrets(envelope runtime.VerifiedEnvelope, placement runtime.ResolvedPlacement) []*heldRuntimeSecret {
	spec, resource := placement.Docker, placement.Resource
	scope := runtimeSecretScope{key: envelope.Key(), agent: envelope.Target().AgentID, resource: resource.ID, gen: resource.Generation,
		scope: workcodec.BuildScope{Project: spec.SecretScope.Project, Environment: spec.EnvironmentID, Trust: spec.SecretScope.Trust,
			Enrollment: spec.SecretScope.Enrollment}}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.dropSupersededRuntimeSecretsLocked(scope)
	now := time.Now()
	for _, ref := range spec.Secrets {
		entry := p.runtimeSecrets[runtimeSecretKey{scope, ref}]
		if entry == nil || entry.fence >= resource.Fence || !now.Before(entry.expires) {
			return nil
		}
	}
	staged := make([]*heldRuntimeSecret, 0, len(spec.Secrets))
	for _, ref := range spec.Secrets {
		key := runtimeSecretKey{scope, ref}
		entry := p.runtimeSecrets[key]
		delete(p.runtimeSecrets, key)
		entry.timer.Stop()
		staged = append(staged, entry)
	}
	return staged
}

// dropSupersededRuntimeSecretsLocked discards inputs staged for an earlier
// generation of the same resource. The journal accepted the newer generation,
// so an EnsureRevision of an earlier one is fenced and cannot consume them.
func (p *imagePullRuntime) dropSupersededRuntimeSecretsLocked(current runtimeSecretScope) {
	for key, entry := range p.runtimeSecrets {
		if key.scope.agent == current.agent && key.scope.resource == current.resource && key.scope.gen < current.gen {
			entry.timer.Stop()
			delete(p.runtimeSecrets, key)
		}
	}
}
