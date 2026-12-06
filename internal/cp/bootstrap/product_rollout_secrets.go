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
	"github.com/codename-dev/codename/internal/workcodec"
)

func (d productReleaseDispatch) issueRuntimeSecretRevision(ctx context.Context, app rollout.Application, cmd releases.Command,
	logical, ensure ports.StepKey, source postgres.DockerStep) error {
	bindings, err := source.RuntimeSecrets.Bindings()
	if err != nil || len(bindings) == 0 || d.keys == nil || d.keys() == nil {
		return d.settle(ctx, app, cmd, logical, releases.Failed)
	}
	steps := make([]work.StepNumber, len(bindings))
	for i := range steps {
		var ok bool
		steps[i], ok = work.DockerSecretStep(ensure.Step, i)
		if !ok {
			return d.settle(ctx, app, cmd, logical, releases.Failed)
		}
	}
	stages, err := d.store.DockerSecretStages(ctx, ensure, steps)
	if err != nil {
		return err
	}
	for i, stage := range stages {
		switch stage.Phase {
		case "", "pending":
			delivery := ensure
			delivery.Step = steps[i]
			if err := d.issueRuntimeSecretDelivery(ctx, app.Scope.Ref(), delivery, source, bindings[i]); err != nil {
				return err
			}
			return stagePending(time.Second)
		case "Completed":
			if !currentDelivery(stage) {
				return d.settle(ctx, app, cmd, logical, releases.Failed)
			}
		case "ResultUnknown":
			return d.settle(ctx, app, cmd, logical, releases.Unknown)
		default:
			return d.settle(ctx, app, cmd, logical, releases.Failed)
		}
	}
	return d.issue(ctx, app, cmd, ensure, retiredInstance{})
}

func currentDelivery(stage postgres.ImagePullStage) bool {
	report, err := agentwire.DecodeCommittedReceipt(stage.Proof.SigningBytes, stage.Proof.Signature)
	return err == nil && stage.Fresh && stage.Session != (work.ID{}) && succeeded(report) &&
		report.GetReportProof().GetSessionId() == stage.Session.String()
}

func (d productReleaseDispatch) issueRuntimeSecretDelivery(ctx context.Context, scope model.ScopeRef, key ports.StepKey,
	source postgres.DockerStep, binding postgres.DockerSecretBinding) error {
	raw, err := d.store.DockerSecretDraft(ctx, key, binding, source.PullKey)
	if errors.Is(err, postgres.ErrNotFound) {
		raw, err = d.sealedRuntimeSecret(ctx, key, source, binding)
	}
	if err != nil {
		return err
	}
	input, err := agentwire.DecodeSignerInput(raw)
	if err != nil {
		return errcode.SECRET001
	}
	source.RuntimeDelivery = binding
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

func (d productReleaseDispatch) sealedRuntimeSecret(ctx context.Context, key ports.StepKey, source postgres.DockerStep,
	ref postgres.DockerSecretBinding) ([]byte, error) {
	var raw []byte
	err := d.store.WithDockerSecretMaterial(ctx, key, source, ref,
		func(scope model.ScopeRef, version ports.SecretVersionRef, payload ports.StorageCiphertext, public [32]byte) error {
			identity := work.WorkKey{InstallationID: scope.InstallationID, OrganizationID: key.OrganizationID,
				OperationID: work.ID(key.OperationID), Step: key.Step, TargetID: source.Target}
			header, err := workcodec.BuildDeliveryBinding(identity, source.Agent, work.Generation(source.Enrollment),
				source.PullKey, version.SecretID, version.VersionID, work.RuntimeSecretPurpose)
			if err != nil {
				return errcode.SECRET001
			}
			sealed, err := secrets.SealRuntimeSecret(d.keys(), scope, version, payload, public, source.PullKey, header)
			if err != nil {
				return errcode.SECRET001
			}
			raw, err = workcodec.EncodeDockerSecretDelivery(source.Target, ref.Ref, workcodec.BuildDeliveryInput{
				Secret: version.SecretID, Version: version.VersionID, KeyID: source.PullKey, Sealed: sealed,
			})
			return err
		})
	return raw, err
}
