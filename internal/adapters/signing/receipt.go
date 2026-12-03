package signing

import (
	"context"
	"crypto/ed25519"
	"math"
	"regexp"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/workcodec"
)

type NodeReceipts struct {
	Authorities ports.ReceiptAuthorities
}

func (v NodeReceipts) VerifyReceipt(ctx context.Context, org ports.ID, frame []byte) (ports.VerifiedReceipt, error) {
	if v.Authorities == nil {
		return ports.VerifiedReceipt{}, errcode.PLATFORM001
	}
	message := new(workcodec.Receipt)
	if err := workcodec.Decode(frame, message); err != nil {
		return ports.VerifiedReceipt{}, errcode.AGENT003
	}
	proof, err := workcodec.DecodeWorkReceiptProof(frame)
	if err != nil || !validReceiptClaims(proof) {
		return ports.VerifiedReceipt{}, errcode.AGENT003
	}
	phase, outcome := receiptPhase(message)
	if phase == "" {
		return ports.VerifiedReceipt{}, errcode.AGENT003
	}
	authority, err := v.Authorities.ReceiptAuthority(ctx, org, ports.ReceiptLookup{
		OperationID: ports.OperationID(proof.OperationID), AgentID: proof.AgentID, TargetID: proof.TargetID,
		SessionID: proof.Report.SessionID, Step: proof.Step, EnvelopeSequence: proof.Sequence,
		ReportSequence: proof.Report.Sequence, WorkDigest: proof.WorkDigest, TrustGeneration: proof.TrustGeneration,
		EnrollmentGeneration: proof.EnrollmentGeneration, ResourceGeneration: proof.ResourceGeneration,
		LeaseFence: proof.LeaseFence, ResourceFence: proof.ResourceFence, Attempt: proof.Attempt, Phase: phase,
	})
	if err != nil {
		return ports.VerifiedReceipt{}, err
	}
	session := ports.AgentSessionRef{
		SessionID: proof.Report.SessionID, AgentID: proof.AgentID,
		TrustGeneration: proof.TrustGeneration, EnrollmentGeneration: proof.EnrollmentGeneration,
	}
	report := proof.Report
	if session != authority.Session || proof.TargetID != authority.TargetID || report.KeyID != authority.KeyID ||
		report.Challenge != authority.Challenge || authority.Challenge == (work.Digest{}) ||
		authority.Resource.Generation != proof.ResourceGeneration || authority.Resource.Fence != proof.ResourceFence ||
		!ed25519.Verify(authority.PublicKey[:], report.Evidence.Input, report.Evidence.Signature) {
		return ports.VerifiedReceipt{}, errcode.AGENT003
	}
	result, err := receiptResult(message, authority, outcome)
	if err != nil {
		return ports.VerifiedReceipt{}, err
	}
	digest, err := workcodec.ReceiptDigest(message)
	if err != nil {
		return ports.VerifiedReceipt{}, errcode.AGENT003
	}
	return ports.VerifiedReceipt{
		Fence: ports.LeaseFence{
			Key:   ports.StepKey{OrganizationID: org, OperationID: ports.OperationID(proof.OperationID), Step: proof.Step, TrustGeneration: proof.TrustGeneration},
			Token: proof.LeaseFence, Attempt: proof.Attempt, WorkDigest: proof.WorkDigest,
		},
		Receipt: ports.StepReceipt{WorkDigest: proof.WorkDigest, Result: result},
		Report:  ports.VerifiedReport{Session: session, Sequence: report.Sequence, Digest: digest},
		Phase:   phase, TargetID: proof.TargetID, EnvelopeSequence: proof.Sequence, Counter: report.JournalCounter,
		KeyID: report.KeyID, SigningBytes: report.Evidence.Input, Signature: report.Evidence.Signature,
	}, nil
}

func validReceiptClaims(r workcodec.WorkReceiptProof) bool {
	return r.Report.AgentID == r.AgentID && r.AgentID != (work.ID{}) && r.Report.SessionID != (work.ID{}) &&
		r.OperationID != (work.ID{}) && r.TargetID != (work.ID{}) && r.WorkDigest != (work.Digest{}) &&
		r.Step <= math.MaxInt32 && r.Attempt > 0 && r.Attempt <= math.MaxInt32 &&
		r.Sequence > 0 && r.Sequence <= math.MaxInt64 && r.Report.Sequence != 0 &&
		r.Report.Sequence == r.Report.JournalCounter && r.Report.Sequence <= math.MaxInt64 &&
		r.TrustGeneration > 0 && r.TrustGeneration <= math.MaxInt64 &&
		r.EnrollmentGeneration > 0 && r.EnrollmentGeneration <= math.MaxInt64 &&
		r.LeaseFence > 0 && r.LeaseFence <= math.MaxInt64 &&
		r.ResourceFence > 0 && r.ResourceFence <= math.MaxInt64 &&
		r.ResourceGeneration > 0 && r.ResourceGeneration <= math.MaxInt64 && r.Report.KeyID != ""
}

func receiptPhase(message *workcodec.Receipt) (string, runtime.Outcome) {
	switch message.ReceiptPhase {
	case workcodec.UnspecifiedReceipt:
		return "", 0
	case workcodec.Accepted:
		return "Accepted", 0
	case workcodec.Completed:
		return "Completed", runtime.OutcomeObserved
	case workcodec.Rejected:
		return "Rejected", runtime.OutcomeRejected
	case workcodec.ResultUnknown:
		return "ResultUnknown", runtime.OutcomeUnknown
	default:
		return "", 0
	}
}

var receiptCode = regexp.MustCompile(`^E-[A-Z]+-[0-9]{3}$`)

func receiptResult(message *workcodec.Receipt, authority ports.ReceiptAuthority, outcome runtime.Outcome) (runtime.Receipt, error) {
	resource := authority.Resource
	if resource.ID == (work.ID{}) {
		return runtime.Receipt{}, errcode.AGENT003
	}
	if outcome == runtime.OutcomeObserved || authority.Route {
		if len(message.ResourceIds) != 1 || message.ResourceIds[0] != resource.ID.String() {
			return runtime.Receipt{}, errcode.AGENT003
		}
	} else if len(message.ResourceIds) != 0 {
		return runtime.Receipt{}, errcode.AGENT003
	}
	var expectedGeneration uint64
	if outcome == runtime.OutcomeObserved {
		expectedGeneration = uint64(resource.Generation)
	}
	if message.ObservedGeneration != expectedGeneration {
		return runtime.Receipt{}, errcode.AGENT003
	}
	result := runtime.Receipt{Resource: resource, Outcome: outcome}
	switch {
	case outcome == runtime.OutcomeUnknown:
		if authority.Build || !workcodec.ValidResultUnknown(message) {
			return runtime.Receipt{}, errcode.AGENT003
		}
		result.Code = workcodec.ResultUnknownCode
	case message.Code == "", receiptCode.MatchString(message.Code):
		result.Code = message.Code
	case outcome == runtime.OutcomeRejected && message.Code == "execution-not-authorized":
	default:
		return runtime.Receipt{}, errcode.AGENT003
	}
	return result, nil
}
