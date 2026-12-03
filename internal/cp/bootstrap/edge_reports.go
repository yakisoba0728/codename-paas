package bootstrap

import (
	"context"
	"crypto/ed25519"

	"github.com/codename-dev/codename/internal/domain/operations"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

type EdgeReportSession = ports.RouteReportSession

type EdgeReportSessions func(context.Context, work.ID, ports.AgentSessionRef) (EdgeReportSession, error)

type EdgeReceiptVerifier struct {
	Sessions EdgeReportSessions
}

func (v EdgeReceiptVerifier) VerifyReceipt(ctx context.Context, org ports.ID, raw []byte) (operations.VerifiedReceipt, error) {
	receipt := new(agentwire.Receipt)
	if v.Sessions == nil || agentwire.Decode(raw, receipt) != nil || len(receipt.ResourceIds) != 1 {
		return operations.VerifiedReceipt{}, errcode.AGENT003
	}
	proof, err := agentwire.DecodeWorkReceiptProof(raw)
	resource, idErr := work.ParseID(receipt.ResourceIds[0])
	if err != nil || idErr != nil || resource == (work.ID{}) || proof.AgentID != proof.Report.AgentID ||
		proof.Report.KeyID == "" || proof.Report.Sequence == 0 || proof.Report.JournalCounter == 0 {
		return operations.VerifiedReceipt{}, errcode.AGENT003
	}
	ref := ports.AgentSessionRef{AgentID: proof.AgentID, SessionID: proof.Report.SessionID,
		EnrollmentGeneration: proof.EnrollmentGeneration, TrustGeneration: proof.TrustGeneration}
	authorized, err := v.Sessions(ctx, org, ref)
	if err != nil {
		return operations.VerifiedReceipt{}, err
	}
	evidence := proof.Report.Evidence
	if authorized.Ref != ref || authorized.Target != proof.TargetID || authorized.KeyID != proof.Report.KeyID ||
		authorized.Challenge != proof.Report.Challenge || len(authorized.PublicKey) != ed25519.PublicKeySize ||
		!ed25519.Verify(authorized.PublicKey, evidence.Input, evidence.Signature) {
		return operations.VerifiedReceipt{}, errcode.AGENT003
	}
	return projectEdgeReceipt(receipt, proof, resource, org, ref)
}

func projectEdgeReceipt(receipt *agentwire.Receipt, proof agentwire.WorkReceiptProof, resource, org work.ID,
	ref ports.AgentSessionRef) (operations.VerifiedReceipt, error) {
	phase, outcome, err := edgeReceiptPhase(receipt)
	if err != nil {
		return operations.VerifiedReceipt{}, err
	}
	digest, err := agentwire.ReceiptDigest(receipt)
	if err != nil {
		return operations.VerifiedReceipt{}, errcode.AGENT003
	}
	code := receipt.Code
	if outcome == runtime.OutcomeUnknown {
		code = agentwire.ResultUnknownCode
	}
	return operations.VerifiedReceipt{
		Fence: ports.LeaseFence{
			Key: ports.StepKey{OrganizationID: org, OperationID: ports.OperationID(proof.OperationID),
				Step: proof.Step, TrustGeneration: ref.TrustGeneration},
			Token: proof.LeaseFence, WorkDigest: proof.WorkDigest, Attempt: proof.Attempt,
		},
		Receipt: ports.StepReceipt{WorkDigest: proof.WorkDigest, Result: runtime.Receipt{
			Outcome: outcome, Code: code, Resource: work.ResourceRef{ID: resource,
				Generation: proof.ResourceGeneration, Fence: proof.ResourceFence},
		}},
		Report: ports.VerifiedReport{Session: ref, Sequence: proof.Report.Sequence, Digest: digest},
		Phase:  phase, TargetID: proof.TargetID, EnvelopeSequence: proof.Sequence,
		Counter: proof.Report.JournalCounter, KeyID: proof.Report.KeyID,
		SigningBytes: proof.Report.Evidence.Input, Signature: proof.Report.Evidence.Signature,
	}, nil
}

func edgeReceiptPhase(r *agentwire.Receipt) (string, runtime.Outcome, error) {
	if r.ResourceGeneration == 0 || r.ResourceFence == 0 || r.Attempt == 0 || r.LeaseFence == 0 {
		return "", 0, errcode.AGENT003
	}
	switch r.ReceiptPhase {
	case agentwire.UnspecifiedReceipt:
		return "", 0, errcode.AGENT003
	case agentwire.Accepted:
		if r.ObservedGeneration == 0 && r.Code == "" {
			return "Accepted", 0, nil
		}
	case agentwire.Completed:
		if r.ObservedGeneration == r.ResourceGeneration && r.Code == "" {
			return "Completed", runtime.OutcomeObserved, nil
		}
	case agentwire.Rejected:
		if r.ObservedGeneration == 0 && (r.Code == string(errcode.ROUTE002) || r.Code == string(errcode.AGENT003)) {
			return "Rejected", runtime.OutcomeRejected, nil
		}
	case agentwire.ResultUnknown:
		if agentwire.ValidResultUnknown(r) {
			return "ResultUnknown", runtime.OutcomeUnknown, nil
		}
	}
	return "", 0, errcode.AGENT003
}
