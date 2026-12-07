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

func (d productReleaseDispatch) issueRuntimeSecretRevision(ctx context.Context, app rollout.Application, cmd releases.Command,
	logical, ensure ports.StepKey, source postgres.DockerStep) error {
	ready, err := d.prepareRuntimeSecretWindow(ctx, app, cmd, logical, ensure, source)
	if !ready || err != nil {
		return err
	}
	return d.issue(ctx, app, cmd, ensure, retiredInstance{})
}

func (d productReleaseDispatch) prepareRuntimeSecretWindow(ctx context.Context, app rollout.Application, cmd releases.Command,
	logical, ensure ports.StepKey, source postgres.DockerStep) (bool, error) {
	bindings, err := source.RuntimeSecrets.Bindings()
	if err != nil || len(bindings) == 0 || d.keys == nil || d.keys() == nil {
		return false, d.settle(ctx, app, cmd, logical, releases.Failed)
	}
	return driveRuntimeDeliveries(ctx, time.Now().Add(runtimeDeliveryBurst), runtimeDeliveryPoll, time.Now, waitRuntimeDelivery,
		func(ctx context.Context) (bool, error) {
			return d.stageRuntimeSecret(ctx, app, cmd, logical, ensure, source, bindings)
		})
}

// Deliveries share the resource fence, so they run one after another. One job
// run keeps issuing them while receipts arrive; returning to the queue for
// every delivery would cost a snooze and a poll each and could outlast the
// freshness window for the largest approved input set.
const (
	runtimeDeliveryBurst = 30 * time.Second
	runtimeDeliveryPoll  = 100 * time.Millisecond
)

func driveRuntimeDeliveries(ctx context.Context, until time.Time, poll time.Duration, now func() time.Time,
	wait func(context.Context, time.Duration) error, stage func(context.Context) (bool, error)) (bool, error) {
	for {
		ready, err := stage(ctx)
		var pending stagePending
		if ready || !errors.As(err, &pending) || !now().Add(poll).Before(until) {
			return ready, err
		}
		if wait(ctx, poll) != nil {
			return false, err
		}
	}
}

func waitRuntimeDelivery(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (d productReleaseDispatch) stageRuntimeSecret(ctx context.Context, app rollout.Application, cmd releases.Command,
	logical, ensure ports.StepKey, source postgres.DockerStep, bindings []postgres.DockerSecretBinding) (bool, error) {
	stages, issued, err := d.store.DockerSecretStages(ctx, ensure, len(bindings))
	if err != nil || issued {
		return issued, err
	}
	decision, index, step := nextRuntimeDelivery(ensure.Step, source.PullKey, stages)
	switch decision {
	case runtimeReady:
		return true, nil
	case runtimeWait:
		return false, stagePending(time.Second)
	case runtimeUnknown:
		return false, d.settle(ctx, app, cmd, logical, releases.Unknown)
	case runtimeFailed:
		return false, d.settle(ctx, app, cmd, logical, releases.Failed)
	case runtimeSend:
		if prior := stages[index]; prior.Step != 0 && prior.Step != step && supersededRuntimeDelivery(prior) {
			superseded := ensure
			superseded.Step = prior.Step
			if err := d.store.SettleSupersededRuntimeDelivery(ctx, superseded, !prior.Unaccepted); err != nil {
				return false, err
			}
		}
		delivery := ensure
		delivery.Step = step
		if err := d.issueRuntimeSecretDelivery(ctx, app.Scope.Ref(), delivery, source, bindings[index]); err != nil {
			return false, err
		}
		return false, stagePending(time.Second)
	}
	return false, errcode.WORK001
}

type runtimeDeliveryDecision uint8

const (
	runtimeReady runtimeDeliveryDecision = iota
	runtimeWait
	runtimeSend
	runtimeUnknown
	runtimeFailed
)

func nextRuntimeDelivery(ensure work.StepNumber, seal work.Digest, stages []postgres.DockerSecretStage) (runtimeDeliveryDecision, int, work.StepNumber) {
	// A pending delivery owns the resource fence even when an earlier receipt
	// belongs to a closed session. Wait for its terminal evidence first.
	for _, stage := range stages {
		if supersededRuntimeDelivery(stage) {
			continue
		}
		switch stage.Phase {
		case "pending":
			if stage.Expired {
				return runtimeUnknown, 0, 0
			}
			return runtimeWait, 0, 0
		case "ResultUnknown":
			return runtimeUnknown, 0, 0
		}
	}
	for i, stage := range stages {
		decision, step := nextRuntimeSecretStage(ensure, i, seal, stage)
		if decision != runtimeReady {
			return decision, i, step
		}
	}
	return runtimeReady, 0, 0
}

func nextRuntimeSecretStage(ensure work.StepNumber, index int, seal work.Digest, stage postgres.DockerSecretStage) (runtimeDeliveryDecision, work.StepNumber) {
	var step work.StepNumber
	var ok bool
	switch stage.Phase {
	case "":
		step, ok = work.DockerSecretStep(ensure, index)
	case "pending", "ResultUnknown":
		// Only a delivery confirmed to have no effect reaches this point.
		step, ok = work.NextDockerSecretStep(stage.Step)
	case "Rejected":
		// A rejection had no effect. Issue the same step key once more; the
		// worker and the signer recheck the identity, key and version first.
		if stage.Attempt != 1 {
			return runtimeFailed, 0
		}
		step, ok = stage.Step, true
	case "Completed":
		accepted, completed, valid := runtimeDeliveryReceipts(stage)
		if !valid {
			return runtimeFailed, 0
		}
		if stage.Session == (work.ID{}) {
			return runtimeWait, 0
		}
		if currentRuntimeDelivery(stage, seal, accepted, completed) {
			return runtimeReady, 0
		}
		step, ok = work.NextDockerSecretStep(stage.Step)
	}
	if !ok {
		return runtimeFailed, 0
	}
	return runtimeSend, step
}

func runtimeDeliveryReceipts(stage postgres.DockerSecretStage) (accepted, completed *agentwire.Receipt, ok bool) {
	accepted, aerr := agentwire.DecodeCommittedReceipt(stage.Accepted.SigningBytes, stage.Accepted.Signature)
	completed, cerr := agentwire.DecodeCommittedReceipt(stage.Proof.SigningBytes, stage.Proof.Signature)
	return accepted, completed, aerr == nil && cerr == nil && accepted.GetReceiptPhase() == agentwire.Accepted && succeeded(completed)
}

func currentRuntimeDelivery(stage postgres.DockerSecretStage, seal work.Digest, accepted, completed *agentwire.Receipt) bool {
	session := stage.Session.String()
	// A terminal receipt may be re-signed during journal replay. The recorded
	// acceptance preceded opening the value and must belong to this session too.
	return stage.Fresh && stage.Seal == seal && stage.Session != (work.ID{}) &&
		accepted.GetReportProof().GetSessionId() == session && completed.GetReportProof().GetSessionId() == session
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
			header, err := agentwire.BuildDeliveryBinding(identity, source.Agent, work.Generation(source.Enrollment),
				source.PullKey, version.SecretID, version.VersionID, work.RuntimeSecretPurpose)
			if err != nil {
				return errcode.SECRET001
			}
			sealed, err := secrets.SealRuntimeSecret(d.keys(), scope, version, payload, public, source.PullKey, header)
			if err != nil {
				return errcode.SECRET001
			}
			raw, err = agentwire.EncodeDockerSecretDelivery(source.Target, ref.Ref, agentwire.BuildDeliveryInput{
				Secret: version.SecretID, Version: version.VersionID, KeyID: source.PullKey, Sealed: sealed,
			})
			return err
		})
	return raw, err
}

// supersededRuntimeDelivery reports an unfinished session-bound delivery whose
// effect is confirmed absent. The node journal may have proved after expiry
// that it never accepted the envelope. Or its receipt was published in a
// session other than the current verified one: the node held the value only
// within that ended session. A receipt from the current session proves
// nothing, since a replay re-signs older acceptances with the current session.
func supersededRuntimeDelivery(stage postgres.DockerSecretStage) bool {
	switch stage.Phase {
	case "pending":
		return stage.Unaccepted || endedSessionReceipt(stage.Accepted.SigningBytes, stage.Accepted.Signature, stage.Session)
	case "ResultUnknown":
		return endedSessionReceipt(stage.Proof.SigningBytes, stage.Proof.Signature, stage.Session)
	}
	return false
}

func endedSessionReceipt(signing, signature []byte, current work.ID) bool {
	if len(signing) == 0 || current == (work.ID{}) {
		return false
	}
	receipt, err := agentwire.DecodeCommittedReceipt(signing, signature)
	if err != nil {
		return false
	}
	session := receipt.GetReportProof().GetSessionId()
	return session != "" && session != current.String()
}
