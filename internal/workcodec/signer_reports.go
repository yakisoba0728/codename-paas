package workcodec

import (
	"time"

	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/work"
	"google.golang.org/protobuf/proto"
)

type SignatureEvidence struct {
	Input, Signature []byte
}

func newSignatureEvidence(message proto.Message, signature []byte) (SignatureEvidence, error) {
	input, err := SigningInput(message)
	if err != nil {
		return SignatureEvidence{}, err
	}
	return SignatureEvidence{Input: input, Signature: signature}, nil
}

type NodeReportProof struct {
	AgentID, SessionID       work.ID
	KeyID                    string
	Sequence, JournalCounter uint64
	Challenge                work.Digest
	Evidence                 SignatureEvidence
}

func signerReportProof(message proto.Message, proof *agentv1.ReportProof) (NodeReportProof, error) {
	challenge, ok := signerDigest(proof.GetSessionChallenge())
	if !ok {
		return NodeReportProof{}, ErrNonCanonical
	}
	evidence, err := newSignatureEvidence(message, proof.Signature)
	if err != nil {
		return NodeReportProof{}, err
	}
	return NodeReportProof{
		AgentID: signerID(proof.AgentId), SessionID: signerID(proof.SessionId), KeyID: proof.KeyId,
		Sequence: proof.ReportSequence, JournalCounter: proof.JournalCounter, Challenge: challenge, Evidence: evidence,
	}, nil
}

type RenewalProof struct {
	CSR                                   []byte
	EnrollmentGeneration, TrustGeneration work.Generation
	Report                                NodeReportProof
}

func DecodeRenewalProof(raw []byte) (RenewalProof, error) {
	message := new(agentv1.CertificateRenewal)
	if err := decodeInto(raw, message); err != nil {
		return RenewalProof{}, err
	}
	proof, err := signerReportProof(message, message.ReportProof)
	if err != nil {
		return RenewalProof{}, err
	}
	return RenewalProof{
		CSR: message.CsrDer, EnrollmentGeneration: work.Generation(message.EnrollmentGeneration),
		TrustGeneration: work.Generation(message.TrustGeneration), Report: proof,
	}, nil
}

type WorkReceiptProof struct {
	WorkAttempt
	Rejected bool
	Report   NodeReportProof
}

func DecodeWorkReceiptProof(raw []byte) (WorkReceiptProof, error) {
	message := new(agentv1.WorkReceipt)
	if err := decodeInto(raw, message); err != nil {
		return WorkReceiptProof{}, err
	}
	digest, ok := signerDigest(message.WorkDigest)
	if !ok {
		return WorkReceiptProof{}, ErrNonCanonical
	}
	proof, err := signerReportProof(message, message.ReportProof)
	if err != nil {
		return WorkReceiptProof{}, err
	}
	return WorkReceiptProof{
		WorkAttempt: WorkAttempt{
			OperationID: signerID(message.OperationId), AgentID: signerID(message.AgentId),
			TargetID: signerID(message.TargetId), Step: work.StepNumber(message.Step), Sequence: message.Sequence,
			WorkDigest: digest, TrustGeneration: work.Generation(message.TrustGeneration),
			EnrollmentGeneration: work.Generation(message.EnrollmentGeneration), ResourceGeneration: work.Generation(message.ResourceGeneration),
			LeaseFence: work.ResourceFence(message.LeaseFence), ResourceFence: work.ResourceFence(message.ResourceFence),
			Attempt: message.Attempt,
		},
		Rejected: message.ReceiptPhase == agentv1.ReceiptPhase_RECEIPT_PHASE_REJECTED,
		Report:   proof,
	}, nil
}

type ResourceWatermark struct {
	ResourceID work.ID
	Generation work.Generation
}

type EnvelopeFloor struct {
	InstallationID, OrganizationID, TargetID work.ID
	TargetKind                               agentv1.TargetKind
}

type CommittedFloor struct {
	Envelope                              *EnvelopeFloor
	AgentID                               work.ID
	TrustGeneration, EnrollmentGeneration work.Generation
	KeyID                                 string
	LastReceiptSequence                   uint64
	Watermarks                            []ResourceWatermark
	Evidence                              SignatureEvidence
}

type HelloCheckpoint struct {
	CommittedFloor
	SessionID        work.ID
	SessionChallenge work.Digest
	ExpiresAt        time.Time
}

type HistoryRegressionProof struct {
	HelloSigningDigest  work.Digest
	LastReceiptSequence uint64
	Watermarks          []ResourceWatermark
	Previous            CommittedFloor
}

type JournalReport struct {
	Instance                                 work.ID
	Digest, PreviousDigest, SessionChallenge work.Digest
	Report                                   NodeReportProof
	Regression                               *HistoryRegressionProof
}

func DecodeJournalReport(raw []byte) (JournalReport, error) {
	message := new(agentv1.JournalProof)
	if err := decodeInto(raw, message); err != nil {
		return JournalReport{}, err
	}
	digest, validDigest := signerDigest(message.JournalDigest)
	previous, validPrevious := signerDigest(message.PreviousJournalDigest)
	challenge, validChallenge := signerDigest(message.SessionChallenge)
	if !validDigest || !validPrevious || !validChallenge {
		return JournalReport{}, ErrNonCanonical
	}
	report, err := signerReportProof(message, message.ReportProof)
	if err != nil {
		return JournalReport{}, err
	}
	regression, err := signerRegression(message.HistoryRegression)
	if err != nil {
		return JournalReport{}, err
	}
	return JournalReport{
		Instance: signerID(message.JournalInstance), Digest: digest, PreviousDigest: previous,
		SessionChallenge: challenge, Report: report, Regression: regression,
	}, nil
}

func signerRegression(message *agentv1.HistoryRegression) (*HistoryRegressionProof, error) {
	if message == nil {
		return nil, nil
	}
	digest, ok := signerDigest(message.HelloSigningDigest)
	if !ok {
		return nil, ErrNonCanonical
	}
	previous, err := signerPreviousFloor(message)
	if err != nil {
		return nil, err
	}
	return &HistoryRegressionProof{
		HelloSigningDigest: digest, LastReceiptSequence: message.LastReceiptSequence,
		Watermarks: signerWatermarks(message.ResourceWatermarks), Previous: previous,
	}, nil
}

func signerPreviousFloor(message *agentv1.HistoryRegression) (CommittedFloor, error) {
	if prior := message.GetPreviousCheckpoint(); prior != nil {
		return signerHelloFloor(prior)
	}
	if prior := message.GetPreviousEnvelope(); prior != nil {
		return signerEnvelopeFloor(prior)
	}
	ack := message.GetPreviousAck()
	if ack == nil {
		return CommittedFloor{}, ErrNonCanonical
	}
	evidence, err := newSignatureEvidence(ack, ack.Signature)
	if err != nil {
		return CommittedFloor{}, err
	}
	return CommittedFloor{
		AgentID: signerID(ack.AgentId), TrustGeneration: work.Generation(ack.TrustGeneration),
		EnrollmentGeneration: work.Generation(ack.EnrollmentGeneration), KeyID: ack.KeyId,
		LastReceiptSequence: ack.CommittedReportSequence, Watermarks: signerWatermarks(ack.ResourceWatermarks),
		Evidence: evidence,
	}, nil
}

func signerEnvelopeFloor(message *agentv1.SignedEnvelope) (CommittedFloor, error) {
	mark := ResourceWatermark{ResourceID: signerID(message.ResourceId), Generation: work.Generation(message.ResourceGeneration)}
	if mark.ResourceID == (work.ID{}) || mark.Generation == 0 || message.SigningFormat != 1 ||
		message.ProtocolVersion == 0 || len(message.InputDigest) != len(work.Digest{}) || len(message.WorkDigest) != len(work.Digest{}) {
		return CommittedFloor{}, ErrNonCanonical
	}
	evidence, err := newSignatureEvidence(message, message.Signature)
	if err != nil {
		return CommittedFloor{}, err
	}
	return CommittedFloor{
		Envelope: &EnvelopeFloor{
			InstallationID: signerID(message.InstallationId), OrganizationID: signerID(message.OrgId),
			TargetID: signerID(message.TargetId), TargetKind: message.TargetKind,
		},
		AgentID: signerID(message.AgentId), KeyID: message.KeyId,
		TrustGeneration: work.Generation(message.TrustGeneration), EnrollmentGeneration: work.Generation(message.EnrollmentGeneration),
		Watermarks: []ResourceWatermark{mark}, Evidence: evidence,
	}, nil
}

func signerHelloFloor(message *agentv1.HelloResult) (CommittedFloor, error) {
	proof := message.CheckpointProof
	if proof == nil || proof.ExpiresAt == nil || len(proof.ClientNonce) != len(work.Digest{}) || message.ProtocolVersion != 1 {
		return CommittedFloor{}, ErrNonCanonical
	}
	evidence, err := newSignatureEvidence(message, proof.Signature)
	if err != nil {
		return CommittedFloor{}, err
	}
	return CommittedFloor{
		AgentID: signerID(message.AgentId), TrustGeneration: work.Generation(message.TrustGeneration),
		EnrollmentGeneration: work.Generation(message.EnrollmentGeneration), KeyID: proof.KeyId,
		LastReceiptSequence: message.LastReceiptSequence, Watermarks: signerWatermarks(message.ResourceWatermarks),
		Evidence: evidence,
	}, nil
}

func DecodeHelloCheckpoint(raw []byte) (HelloCheckpoint, error) {
	message := new(agentv1.HelloResult)
	if err := decodeInto(raw, message); err != nil {
		return HelloCheckpoint{}, err
	}
	challenge, ok := signerDigest(message.SessionChallenge)
	if !ok {
		return HelloCheckpoint{}, ErrNonCanonical
	}
	floor, err := signerHelloFloor(message)
	if err != nil {
		return HelloCheckpoint{}, err
	}
	return HelloCheckpoint{
		CommittedFloor: floor, SessionID: signerID(message.SessionId), SessionChallenge: challenge,
		ExpiresAt: message.CheckpointProof.ExpiresAt.AsTime(),
	}, nil
}

func signerWatermarks(raw []*agentv1.ResourceWatermark) []ResourceWatermark {
	marks := make([]ResourceWatermark, len(raw))
	for i, mark := range raw {
		marks[i] = ResourceWatermark{ResourceID: signerID(mark.ResourceId), Generation: work.Generation(mark.MaxGeneration)}
	}
	return marks
}
