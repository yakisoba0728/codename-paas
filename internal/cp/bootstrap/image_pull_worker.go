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
	for _, retry := range []bool{false, true} {
		delivery, ensure := logical, logical
		delivery.Step, ensure.Step = work.DockerPullSteps(logical.Step, retry)
		stage, used, err := d.store.ImagePullStages(ctx, logical, delivery.Step, ensure.Step)
		if err != nil {
			return err
		}
		switch nextPrivatePull(stage, used, retry) {
		case pullRetry:
			continue
		case pullEnsure:
			if source.RuntimeSecrets != "" {
				return d.issueRuntimeSecretRevision(ctx, app, cmd, logical, ensure, source)
			}
			return d.issue(ctx, app, cmd, ensure, retiredInstance{})
		case pullSettled:
			return nil
		case pullUnknown:
			return d.settle(ctx, app, cmd, logical, releases.Unknown)
		case pullFailed:
			return d.settle(ctx, app, cmd, logical, releases.Failed)
		case pullWait:
			return stagePending(time.Second)
		case pullDeliver:
			// Open the short-lived pull window only after all sealed runtime
			// inputs are staged. A pending pull already owns the resource fence.
			if stage.Phase == "" && source.RuntimeSecrets != "" {
				if ready, err := d.prepareRuntimeSecretWindow(ctx, app, cmd, logical, ensure, source); !ready || err != nil {
					return err
				}
			}
			return d.requestPullDelivery(ctx, app, cmd, logical, delivery, ensure.Step, source)
		}
	}
	return errcode.WORK001
}

type privatePullDecision uint8

const (
	pullDeliver privatePullDecision = iota
	pullEnsure
	pullRetry
	pullSettled
	pullUnknown
	pullFailed
	pullWait
)

func nextPrivatePull(delivered, consumed postgres.ImagePullStage, retry bool) privatePullDecision {
	if consumed.Phase == "pending" {
		return pullEnsure
	}
	if consumed.Phase != "" {
		if !retry && consumed.Phase == "Rejected" && consumed.Code == string(errcode.RUN002) {
			return pullRetry
		}
		return pullSettled
	}
	switch delivered.Phase {
	case "", "pending":
		return pullDeliver
	case "ResultUnknown":
		return pullUnknown
	case "Rejected":
		if !retry && delivered.Code == string(errcode.RUN002) {
			return pullRetry
		}
	case "Completed":
		return nextDeliveredPull(delivered, retry)
	}
	return pullFailed
}

func nextDeliveredPull(delivered postgres.ImagePullStage, retry bool) privatePullDecision {
	report, err := agentwire.DecodeCommittedReceipt(delivered.Proof.SigningBytes, delivered.Proof.Signature)
	if err != nil || delivered.Code != "" {
		return pullFailed
	}
	sameSession := delivered.Session != (work.ID{}) && report.GetReportProof().GetSessionId() == delivered.Session.String()
	if delivered.Fresh && sameSession {
		return pullEnsure
	}
	if !delivered.Expired && (sameSession || delivered.Session == (work.ID{})) {
		return pullWait
	}
	if !retry {
		return pullRetry
	}
	return pullFailed
}

func (d productReleaseDispatch) requestPullDelivery(ctx context.Context, app rollout.Application, cmd releases.Command,
	logical, delivery ports.StepKey, ensure work.StepNumber, source postgres.DockerStep) error {
	if d.keys == nil || d.keys() == nil {
		return d.settle(ctx, app, cmd, logical, releases.Failed)
	}
	if err := d.deliverPull(ctx, app.Scope.Ref(), delivery, ensure, source); err != nil {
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
	source.RuntimeSecrets = ""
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
