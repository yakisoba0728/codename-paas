package bootstrap

import (
	"bytes"
	"context"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/domain/trust"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/workcodec"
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
		return nil
	}
	if len(e.Signature) != 0 || bindings == "" {
		return nil
	}
	refs, err := bindings.Bindings()
	if err != nil {
		return err
	}
	for i, ref := range refs {
		step, ok := work.DockerSecretStep(e.Lease.Key.Step, i)
		if !ok {
			return trust.ErrDenied
		}
		stage, err := tx.ImagePullStage(ctx, step, "DeliverSecret")
		if err != nil || !s.matchesRuntimeDelivery(*e, node, stage, step, ref) {
			return trust.ErrDenied
		}
	}
	return nil
}

func (s workEvidenceStore) matchesRuntimeDelivery(e postgres.ManagedStepEvidence, node postgres.AgentIdentityRow,
	stage postgres.ImagePullStage, step work.StepNumber, binding postgres.DockerSecretBinding) bool {
	ensure, _, valid := work.ParseDockerSecretStep(step)
	if !valid || ensure != e.Lease.Key.Step || !stage.Fresh || stage.Session == (work.ID{}) {
		return false
	}
	report, ok := s.pullStageReport(e, node.PublicKey, stage, step)
	if !ok || !succeeded(report) || report.GetReportProof().GetSessionId() != stage.Session.String() {
		return false
	}
	approved, err := runtimeDeliveryInput(e.Target, node.SealID, binding, stage.Proof.Input)
	return err == nil && bytes.Equal(approved, stage.Proof.Input)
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
	return workcodec.EncodeDockerSecretDelivery(target, binding.Ref, workcodec.BuildDeliveryInput{
		Secret: binding.Secret, Version: binding.Ref.Version, KeyID: seal, Sealed: input.GetDeliverSecret().GetSealedValue(),
	})
}
