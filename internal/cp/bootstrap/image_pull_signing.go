package bootstrap

import (
	"bytes"
	"context"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/domain/trust"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

func approvedPullDelivery(view *workEvidence, seal work.Digest) (*workEvidence, error) {
	e := view.evidence
	delivery, ensure := work.DockerPullSteps(e.LogicalStep)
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

func (s workEvidenceStore) verifyPullDelivery(ctx context.Context, tx *postgres.SigningStepTx, e postgres.ManagedStepEvidence,
	node postgres.AgentIdentityRow) error {
	delivery, ensure := work.DockerPullSteps(e.LogicalStep)
	if e.Lease.Key.Step != ensure || e.Resource != e.Service {
		return trust.ErrDenied
	}
	proof, session, err := tx.PriorImagePull(ctx, e, delivery)
	if err != nil || session == (work.ID{}) {
		return trust.ErrDenied
	}
	done, ok := verifyPriorWork(s.installation, e, node.PublicKey, proof)
	if !ok || done.Operation != work.ID(e.Lease.Key.OperationID) || done.Step != delivery || done.Generation != e.Generation {
		return trust.ErrDenied
	}
	receipt, err := agentwire.DecodeCommittedReceipt(proof.SigningBytes, proof.Signature)
	if err != nil || receipt.GetReportProof().GetSessionId() != session.String() {
		return trust.ErrDenied
	}
	image, err := agentwire.PullImageDigest(e.Repository, e.ImageDigest, e.PullVersion)
	if err != nil {
		return trust.ErrDenied
	}
	secret := done.Input.GetDeliverSecret()
	approved, err := agentwire.EncodeImagePullDelivery(ensure, image, agentwire.BuildDeliveryInput{
		Secret: e.PullSecret, Version: e.PullVersion, KeyID: node.SealID, Sealed: secret.GetSealedValue(),
	})
	if err != nil || !bytes.Equal(approved, proof.Input) {
		return trust.ErrDenied
	}
	return nil
}
