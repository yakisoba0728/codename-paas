package bootstrap

import (
	"bytes"
	"context"
	"crypto/ed25519"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/domain/trust"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

func runtimeSecretDelivery(e postgres.ManagedStepEvidence) bool {
	_, _, ok := work.ParseDockerSecretStep(e.Lease.Key.Step)
	return ok
}

func approvedDockerRevision(e postgres.ManagedStepEvidence) (agentwire.SignerInput, []byte, error) {
	refs, err := e.RuntimeSecrets.Refs()
	if err != nil {
		return agentwire.SignerInput{}, nil, trust.ErrDenied
	}
	return agentwire.PrepareDockerRevision(agentwire.DockerRevisionInput{
		Application: e.Application, Service: e.Service, Revision: e.Revision, Placement: e.Placement,
		Slot: e.Slot, Repository: e.Repository, ImageDigest: e.ImageDigest, PullVersion: e.PullVersion,
		Port: checkedEvidencePort(e.Port), RestartOrdinal: e.RestartOrdinal, Secrets: refs,
	})
}

func (s workEvidenceStore) approveDockerSecrets(ctx context.Context, tx *postgres.SigningStepTx,
	e *postgres.ManagedStepEvidence, node postgres.AgentIdentityRow) error {
	if e.Stage != postgres.StagePrepare {
		return nil
	}
	bindings, err := tx.RuntimeSecretBindings(ctx, *e)
	if err != nil {
		return err
	}
	e.RuntimeSecrets = bindings
	if e.PullDelivery {
		return nil
	}
	if runtimeSecretDelivery(*e) {
		binding, err := approvedRuntimeBinding(*e)
		if err != nil {
			return err
		}
		match, err := tx.MatchesRuntimeSecretIntent(ctx, *e, binding, node.SealID)
		if err != nil || !match {
			return trust.ErrDenied
		}
		return s.approveRuntimeSecretRefresh(ctx, tx, *e, binding, node)
	}
	if len(e.Signature) != 0 || bindings == "" {
		return nil
	}
	refs, err := bindings.Bindings()
	if err != nil {
		return err
	}
	stages, err := tx.DockerSecretStages(ctx, e.Lease.Key.Step, len(refs))
	if err != nil {
		return err
	}
	for i, ref := range refs {
		if !s.matchesRuntimeDelivery(*e, node, stages[i], i, ref) {
			return trust.ErrDenied
		}
	}
	return nil
}

func (s workEvidenceStore) approveRuntimeSecretRefresh(ctx context.Context, tx *postgres.SigningStepTx,
	e postgres.ManagedStepEvidence, binding postgres.DockerSecretBinding, node postgres.AgentIdentityRow) error {
	ensure, index, ok := work.ParseDockerSecretStep(e.Lease.Key.Step)
	base, baseOK := work.DockerSecretStep(ensure, index)
	if !ok || !baseOK {
		return trust.ErrDenied
	}
	if base == e.Lease.Key.Step || len(e.Signature) != 0 {
		return nil
	}
	stages, err := tx.DockerSecretStages(ctx, ensure, index+1)
	if err != nil {
		return err
	}
	prior := stages[index]
	if prior.Step == e.Lease.Key.Step && prior.Phase == "Rejected" && prior.Attempt == 1 {
		// The signer's attempt rule requires the Rejected receipt itself.
		return nil
	}
	next, ok := work.NextDockerSecretStep(prior.Step)
	if ok && next == e.Lease.Key.Step && signerConfirmsSuperseded(prior, node.PublicKey) {
		return nil
	}
	accepted, completed, verified := s.verifiedRuntimeDelivery(e, node, prior, binding)
	if !ok || next != e.Lease.Key.Step || !verified || prior.Session == (work.ID{}) ||
		currentRuntimeDelivery(prior, node.SealID, accepted, completed) {
		return trust.ErrDenied
	}
	return nil
}

func (s workEvidenceStore) matchesRuntimeDelivery(e postgres.ManagedStepEvidence, node postgres.AgentIdentityRow,
	stage postgres.DockerSecretStage, index int, binding postgres.DockerSecretBinding) bool {
	ensure, deliveryIndex, valid := work.ParseDockerSecretStep(stage.Step)
	if !valid || ensure != e.Lease.Key.Step || deliveryIndex != index {
		return false
	}
	accepted, completed, ok := s.verifiedRuntimeDelivery(e, node, stage, binding)
	return ok && currentRuntimeDelivery(stage, node.SealID, accepted, completed)
}

func (s workEvidenceStore) verifiedRuntimeDelivery(e postgres.ManagedStepEvidence, node postgres.AgentIdentityRow,
	stage postgres.DockerSecretStage, binding postgres.DockerSecretBinding) (*agentwire.Receipt, *agentwire.Receipt, bool) {
	if stage.Phase != "Completed" {
		return nil, nil, false
	}
	accepted, completed, valid := runtimeDeliveryReceipts(stage)
	if !valid || !sameRuntimeDeliveryAttempt(accepted, completed) ||
		!ed25519.Verify(node.PublicKey[:], stage.Accepted.SigningBytes, stage.Accepted.Signature) {
		return nil, nil, false
	}
	if _, ok := s.pullStageReport(e, node.PublicKey, stage.ImagePullStage, stage.Step); !ok {
		return nil, nil, false
	}
	approved, err := runtimeDeliveryInput(e.Target, stage.Seal, binding, stage.Proof.Input)
	return accepted, completed, err == nil && bytes.Equal(approved, stage.Proof.Input)
}

func sameRuntimeDeliveryAttempt(a, b *agentwire.Receipt) bool {
	return a.OperationId == b.OperationId && a.Step == b.Step && a.Sequence == b.Sequence && a.Attempt == b.Attempt &&
		a.AgentId == b.AgentId && a.GetReportProof().GetAgentId() == b.AgentId && a.TargetId == b.TargetId &&
		a.TrustGeneration == b.TrustGeneration && a.EnrollmentGeneration == b.EnrollmentGeneration &&
		a.LeaseFence == b.LeaseFence && a.ResourceGeneration == b.ResourceGeneration && a.ResourceFence == b.ResourceFence &&
		bytes.Equal(a.WorkDigest, b.WorkDigest)
}

func approvedRuntimeBinding(e postgres.ManagedStepEvidence) (postgres.DockerSecretBinding, error) {
	ensure, index, ok := work.ParseDockerSecretStep(e.Lease.Key.Step)
	bindings, err := e.RuntimeSecrets.Bindings()
	logical, pullDelivery, _ := work.DockerPullStep(ensure)
	if !ok || pullDelivery || logical != e.LogicalStep || err != nil || index >= len(bindings) || e.Resource != e.Service {
		return postgres.DockerSecretBinding{}, trust.ErrDenied
	}
	return bindings[index], nil
}

func approvedRuntimeDelivery(view *workEvidence, seal work.Digest) (*workEvidence, error) {
	e := view.evidence
	binding, err := approvedRuntimeBinding(e)
	if err != nil {
		return nil, err
	}
	view.approvedBytes, err = runtimeDeliveryInput(e.Target, seal, binding, e.Input)
	if err != nil {
		return nil, trust.ErrDenied
	}
	view.approvedInput, err = agentwire.DecodeSignerInput(view.approvedBytes)
	view.action = work.ActionDeliverSecret
	return view, err
}

func runtimeDeliveryInput(target work.ID, seal work.Digest, binding postgres.DockerSecretBinding, raw []byte) ([]byte, error) {
	input, err := agentwire.DecodeEnvelopeInput(raw)
	if err != nil || input.GetDeliverSecret() == nil {
		return nil, trust.ErrDenied
	}
	return agentwire.EncodeDockerSecretDelivery(target, binding.Ref, agentwire.BuildDeliveryInput{
		Secret: binding.Secret, Version: binding.Ref.Version, KeyID: seal, Sealed: input.GetDeliverSecret().GetSealedValue(),
	})
}

// signerConfirmsSuperseded recomputes from the signer's own records that an
// unfinished delivery had no effect: the journal proof read in this
// transaction, or a node-signed receipt from a session other than the current.
func signerConfirmsSuperseded(prior postgres.DockerSecretStage, public [32]byte) bool {
	var signing, signature []byte
	switch prior.Phase {
	case "pending":
		if prior.Unaccepted {
			return true
		}
		signing, signature = prior.Accepted.SigningBytes, prior.Accepted.Signature
	case "ResultUnknown":
		signing, signature = prior.Proof.SigningBytes, prior.Proof.Signature
	default:
		return false
	}
	return len(signing) != 0 && ed25519.Verify(public[:], signing, signature) && endedSessionReceipt(signing, signature, prior.Session)
}
