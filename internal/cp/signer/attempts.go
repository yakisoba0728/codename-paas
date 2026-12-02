package signer

import (
	"bytes"
	"crypto/ed25519"
	"time"

	"github.com/codename-dev/codename/internal/domain/trust"
	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/workcodec"
	"google.golang.org/protobuf/proto"
)

func checkAttempts(next *agentv1.SignedEnvelope, a Attempts, node trust.Identity, public [32]byte, now time.Time) (bool, error) {
	previousBytes := ports.WirePayload(a.Latest).Bytes()
	if len(previousBytes) == 0 {
		if next.Attempt == 1 {
			return false, nil
		}
		return false, trust.ErrDenied
	}
	prev := new(agentv1.SignedEnvelope)
	if workcodec.Decode(previousBytes, prev) != nil || workcodec.CheckEnvelopeDigests(prev) != nil ||
		prev.KeyId != next.KeyId || prev.TrustGeneration != next.TrustGeneration ||
		prev.EnrollmentGeneration != next.EnrollmentGeneration || !bytes.Equal(prev.WorkDigest, next.WorkDigest) ||
		!verifyMessage(public, prev, prev.Signature) {
		return false, trust.ErrDenied
	}
	if prev.Attempt == next.Attempt {
		if prev.LeaseFence != next.LeaseFence || prev.ResourceFence != next.ResourceFence ||
			prev.PolicyGeneration != next.PolicyGeneration || !bytes.Equal(prev.InputDigest, next.InputDigest) ||
			!now.Before(prev.ExpiresAt.AsTime()) || prev.ExpiresAt.AsTime().After(next.ExpiresAt.AsTime()) {
			return false, trust.ErrDenied
		}
		return true, nil
	}
	if next.Attempt <= prev.Attempt || next.Attempt-prev.Attempt != 1 ||
		next.LeaseFence <= prev.LeaseFence || next.ResourceFence < prev.ResourceFence {
		return false, trust.ErrDenied
	}
	receipt := new(agentv1.WorkReceipt)
	if workcodec.Decode(ports.WirePayload(a.Receipt).Bytes(), receipt) != nil || receipt.ReceiptPhase != agentv1.ReceiptPhase_RECEIPT_PHASE_REJECTED ||
		!receiptMatches(receipt, prev) || !verifyReportProof(node, a.ReportSession, receipt, receipt.ReportProof) {
		return false, trust.ErrDenied
	}
	return false, nil
}

func receiptMatches(r *agentv1.WorkReceipt, env *agentv1.SignedEnvelope) bool {
	return r.OperationId == env.OperationId && r.Step == env.Step && r.Sequence == env.Sequence &&
		bytes.Equal(r.WorkDigest, env.WorkDigest) && r.AgentId == env.AgentId && r.TargetId == env.TargetId &&
		r.TrustGeneration == env.TrustGeneration && r.EnrollmentGeneration == env.EnrollmentGeneration &&
		r.LeaseFence == env.LeaseFence && r.ResourceGeneration == env.ResourceGeneration &&
		r.ResourceFence == env.ResourceFence && r.Attempt == env.Attempt
}

func verifyReportProof(node trust.Identity, session ReportSession, message proto.Message, proof *agentv1.ReportProof) bool {
	return proof != nil && session.Writer == trust.Signer && session.Ref.SessionID != (work.ID{}) &&
		session.Ref.AgentID == node.AgentID && session.TargetID == node.TargetID &&
		session.Ref.TrustGeneration == node.TrustGeneration && session.Ref.EnrollmentGeneration == node.EnrollmentGeneration &&
		proof.AgentId == node.AgentID.String() && proof.SessionId == session.Ref.SessionID.String() &&
		session.KeyID != "" && proof.KeyId == session.KeyID && proof.ReportSequence != 0 &&
		session.Challenge != ([32]byte{}) && bytes.Equal(proof.SessionChallenge, session.Challenge[:]) &&
		verifyMessage(node.PublicKey, message, proof.Signature)
}

func verifyMessage(public [32]byte, message proto.Message, signature []byte) bool {
	body, err := workcodec.SigningInput(message)
	return err == nil && ed25519.Verify(public[:], body, signature)
}
