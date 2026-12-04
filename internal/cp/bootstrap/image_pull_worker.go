package bootstrap

import (
	"context"
	"errors"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/secrets"
	"github.com/codename-dev/codename/internal/cp/worker/rollout"
	"github.com/codename-dev/codename/internal/domain/releases"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

func (d productReleaseDispatch) issuePrivateRevision(ctx context.Context, app rollout.Application, cmd releases.Command,
	logical ports.StepKey, source postgres.DockerStep) error {
	delivery, ensure := logical, logical
	delivery.Step, ensure.Step = work.DockerPullSteps(logical.Step)
	result, err := d.store.ImagePullDeliveryReceipt(ctx, delivery, ensure.Step)
	if err == nil {
		switch {
		case result.Phase == "Completed" && result.Code == "" && (result.Fresh || result.EnsureSent):
			return d.issue(ctx, app, cmd, ensure, retiredInstance{})
		case result.Phase == "ResultUnknown":
			return d.settle(ctx, app, cmd, logical, releases.Unknown)
		default:
			return d.settle(ctx, app, cmd, logical, releases.Failed)
		}
	}
	if !errors.Is(err, postgres.ErrNotFound) {
		return err
	}
	if d.keys == nil || d.keys() == nil {
		return d.settle(ctx, app, cmd, logical, releases.Failed)
	}
	if err := d.deliverPull(ctx, app.Scope.Ref(), delivery, ensure.Step, source); err != nil {
		return err
	}
	return stagePending(time.Second)
}

func (d productReleaseDispatch) deliverPull(ctx context.Context, scope model.ScopeRef, key ports.StepKey,
	ensure work.StepNumber, source postgres.DockerStep) error {
	raw, err := d.store.ImagePullDraft(ctx, key, source)
	if errors.Is(err, postgres.ErrNotFound) {
		raw, err = d.sealedPullInput(ctx, scope, key, ensure, source, d.keys())
	}
	if err != nil {
		return err
	}
	input, err := agentwire.DecodeSignerInput(raw)
	if err != nil {
		return err
	}
	source.PullDelivery = true
	fence, err := d.store.PrepareDockerStep(ctx, key, func(actual postgres.DockerStep) ([]byte, work.Digest, error) {
		if actual != source {
			return nil, work.Digest{}, errcode.WORK001
		}
		return dockerInputDigest(scope.InstallationID, key, actual, input, raw)
	})
	if errors.Is(err, postgres.ErrLeaseBusy) {
		fence, err = d.store.LiveDockerStep(ctx, key)
	}
	if err != nil {
		return err
	}
	_, err = d.signer.SignApprovedStep(ctx, ports.ApprovedStepRef{Key: key, Fence: fence})
	return err
}

func (d productReleaseDispatch) sealedPullInput(ctx context.Context, scope model.ScopeRef, key ports.StepKey,
	ensure work.StepNumber, input postgres.DockerStep, keys *secrets.StorageKeyring) ([]byte, error) {
	image, err := agentwire.PullImageDigest(input.Repository, input.ImageDigest, input.PullVersion)
	if err != nil {
		return nil, err
	}
	identity := work.WorkKey{InstallationID: scope.InstallationID, OrganizationID: key.OrganizationID,
		OperationID: work.ID(key.OperationID), Step: key.Step, TargetID: input.Target}
	binding, err := agentwire.BuildDeliveryBinding(identity, input.Agent, work.Generation(input.Enrollment),
		input.PullKey, input.PullSecret, input.PullVersion, agentwire.RegistryPullPurpose)
	if err != nil {
		return nil, err
	}
	var raw []byte
	err = d.store.WithImagePullMaterial(ctx, key, input,
		func(version ports.SecretVersionRef, ciphertext ports.StorageCiphertext, public [32]byte) error {
			sealed, err := secrets.SealRegistryPull(keys, scope, version, ciphertext, public, input.PullKey, binding)
			if err != nil {
				return err
			}
			raw, err = agentwire.EncodeImagePullDelivery(ensure, image, agentwire.BuildDeliveryInput{
				Secret: input.PullSecret, Version: input.PullVersion, KeyID: input.PullKey, Sealed: sealed,
			})
			return err
		})
	return raw, err
}
