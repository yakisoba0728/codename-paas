package bootstrap

import (
	"bytes"
	"context"
	"crypto/ed25519"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/domain/trust"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

func approvedPullDelivery(view *workEvidence, seal work.Digest) (*workEvidence, error) {
	e := view.evidence
	delivery, ensure := work.DockerPullSteps(e.LogicalStep, work.DockerPullRetry(e.Lease.Key.Step))
	if e.Lease.Key.Step != delivery || e.Resource != e.Service {
		return nil, trust.ErrDenied
	}
	input, err := agentwire.DecodeEnvelopeInput(e.Input)
	if err != nil || input.GetDeliverSecret() == nil {
		return nil, trust.ErrDenied
	}
	image, err := agentwire.PullImageDigest(e.Repository, e.ImageDigest, e.PullVersion)
	if err != nil {
		return nil, trust.ErrDenied
	}
	view.approvedBytes, err = agentwire.EncodeImagePullDelivery(ensure, image, agentwire.BuildDeliveryInput{
		Secret: e.PullSecret, Version: e.PullVersion, KeyID: seal, Sealed: input.GetDeliverSecret().GetSealedValue(),
	})
	if err != nil {
		return nil, trust.ErrDenied
	}
	view.approvedInput, err = agentwire.DecodeSignerInput(view.approvedBytes)
	view.action = work.ActionDeliverSecret
	return view, err
}

func (s workEvidenceStore) approvePrivatePrepare(ctx context.Context, tx *postgres.SigningStepTx, e postgres.ManagedStepEvidence,
	node postgres.AgentIdentityRow) error {
	switch {
	case e.PullVersion == (work.ID{}) || len(e.Signature) != 0:
		return nil
	case !e.PullDelivery:
		return s.verifyPullDelivery(ctx, tx, e, node)
	case work.DockerPullRetry(e.Lease.Key.Step):
		return s.approvePullRetry(ctx, tx, e, node)
	default:
		return nil
	}
}

func (s workEvidenceStore) verifyPullDelivery(ctx context.Context, tx *postgres.SigningStepTx, e postgres.ManagedStepEvidence,
	node postgres.AgentIdentityRow) error {
	retry := work.DockerPullRetry(e.Lease.Key.Step)
	delivery, ensure := work.DockerPullSteps(e.LogicalStep, retry)
	if e.Lease.Key.Step != ensure || e.Resource != e.Service {
		return trust.ErrDenied
	}
	if !retry {
		replacement, _ := work.DockerPullSteps(e.LogicalStep, true)
		stage, err := tx.ImagePullStage(ctx, replacement, "DeliverSecret")
		if err != nil || stage.Phase != "" {
			return trust.ErrDenied
		}
	}
	stage, err := tx.ImagePullStage(ctx, delivery, "DeliverSecret")
	if err != nil || !stage.Fresh || stage.Session == (work.ID{}) {
		return trust.ErrDenied
	}
	report, ok := s.pullDeliveryReport(e, node, stage, delivery, ensure)
	if !ok || !succeeded(report) || report.GetReportProof().GetSessionId() != stage.Session.String() {
		return trust.ErrDenied
	}
	return nil
}

func (s workEvidenceStore) approvePullRetry(ctx context.Context, tx *postgres.SigningStepTx, e postgres.ManagedStepEvidence,
	node postgres.AgentIdentityRow) error {
	delivery, ensure := work.DockerPullSteps(e.LogicalStep, false)
	consumed, err := tx.ImagePullStage(ctx, ensure, "EnsureRevision")
	if err != nil {
		return err
	}
	if consumed.Phase != "" {
		report, ok := s.pullStageReport(e, node.PublicKey, consumed, ensure)
		if !ok || report.ReceiptPhase != agentwire.Rejected || report.Code != string(errcode.RUN002) {
			return trust.ErrDenied
		}
		_, expected, err := agentwire.PrepareDockerRevision(agentwire.DockerRevisionInput{
			Application: e.Application, Service: e.Service, Revision: e.Revision, Placement: e.Placement,
			Slot: e.Slot, Repository: e.Repository, ImageDigest: e.ImageDigest,
			PullVersion: e.PullVersion, Port: checkedEvidencePort(e.Port), RestartOrdinal: e.RestartOrdinal,
		})
		if err != nil || !bytes.Equal(expected, consumed.Proof.Input) {
			return trust.ErrDenied
		}
		return nil
	}

	stage, err := tx.ImagePullStage(ctx, delivery, "DeliverSecret")
	if err != nil {
		return err
	}
	report, ok := s.pullDeliveryReport(e, node, stage, delivery, ensure)
	if !ok {
		return trust.ErrDenied
	}
	if report.ReceiptPhase == agentwire.Rejected && report.Code == string(errcode.RUN002) {
		return nil
	}
	if succeeded(report) && (stage.Expired || stage.Session != (work.ID{}) && report.GetReportProof().GetSessionId() != stage.Session.String()) {
		return nil
	}
	return trust.ErrDenied
}

func (s workEvidenceStore) pullDeliveryReport(e postgres.ManagedStepEvidence, node postgres.AgentIdentityRow,
	stage postgres.ImagePullStage, delivery, ensure work.StepNumber) (*agentwire.Receipt, bool) {
	report, ok := s.pullStageReport(e, node.PublicKey, stage, delivery)
	if !ok {
		return nil, false
	}
	input, err := agentwire.DecodeEnvelopeInput(stage.Proof.Input)
	if err != nil || input.GetDeliverSecret() == nil {
		return nil, false
	}
	image, err := agentwire.PullImageDigest(e.Repository, e.ImageDigest, e.PullVersion)
	if err != nil {
		return nil, false
	}
	approved, err := agentwire.EncodeImagePullDelivery(ensure, image, agentwire.BuildDeliveryInput{
		Secret: e.PullSecret, Version: e.PullVersion, KeyID: node.SealID, Sealed: input.GetDeliverSecret().GetSealedValue(),
	})
	return report, err == nil && bytes.Equal(approved, stage.Proof.Input)
}

func (s workEvidenceStore) pullStageReport(e postgres.ManagedStepEvidence, key [32]byte,
	stage postgres.ImagePullStage, step work.StepNumber) (*agentwire.Receipt, bool) {
	proof := stage.Proof
	report, ok := settledReceipt(receiptScope{
		Installation: s.installation, Organization: e.Lease.Key.OrganizationID, Project: e.Project,
		Environment: e.Environment, Resource: e.Resource, Target: e.Target, Agent: e.Agent, Role: work.RoleWorkload,
	}, [][ed25519.PublicKeySize]byte{key}, proof.Input, proof.SigningBytes, proof.Signature)
	return report, ok && report.ResourceFence < e.Fence && report.ResourceGeneration == e.Generation &&
		report.EnrollmentGeneration == e.Enrollment && report.TrustGeneration == uint64(e.Lease.Key.TrustGeneration) &&
		report.OperationId == work.ID(e.Lease.Key.OperationID).String() && report.Step == uint32(step)
}
