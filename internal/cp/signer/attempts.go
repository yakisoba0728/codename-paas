package signer

import (
	"crypto/ed25519"
	"time"

	"github.com/codename-dev/codename/internal/domain/trust"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/workcodec"
)

func checkAttempts(next *workcodec.SignerEnvelope, a Attempts, node trust.Identity, public [32]byte, now time.Time) (bool, error) {
	previousBytes := ports.WirePayload(a.Latest).Bytes()
	if len(previousBytes) == 0 {
		if next.Attempt == 1 || a.UnsignedPredecessors {
			return false, nil
		}
		return false, trust.ErrDenied
	}
	prev, err := workcodec.DecodeSignedWork(previousBytes)
	if err != nil || prev.KeyID != next.KeyID || prev.TrustGeneration != next.TrustGeneration ||
		prev.EnrollmentGeneration != next.EnrollmentGeneration || prev.WorkDigest != next.WorkDigest ||
		!verifySignature(public, prev.Evidence) {
		return false, trust.ErrDenied
	}
	if prev.Attempt == next.Attempt {
		if prev.LeaseFence != next.LeaseFence || prev.ResourceFence != next.ResourceFence ||
			prev.PolicyGeneration != next.PolicyGeneration || prev.InputDigest != next.InputDigest ||
			!now.Before(prev.ExpiresAt) || prev.ExpiresAt.After(next.ExpiresAt) {
			return false, trust.ErrDenied
		}
		return true, nil
	}
	if next.Attempt <= prev.Attempt || next.Attempt-prev.Attempt != 1 ||
		next.LeaseFence <= prev.LeaseFence || next.ResourceFence < prev.ResourceFence {
		return false, trust.ErrDenied
	}
	receipt, err := workcodec.DecodeWorkReceiptProof(ports.WirePayload(a.Receipt).Bytes())
	if err != nil || !receipt.Rejected || receipt.WorkAttempt != prev.WorkAttempt ||
		!verifyReportProof(node, a.ReportSession, receipt.Report) {
		return false, trust.ErrDenied
	}
	return false, nil
}

func verifyReportProof(node trust.Identity, session ReportSession, proof workcodec.NodeReportProof) bool {
	return proof.Sequence != 0 && verifySessionProof(node, session, proof)
}

func verifySessionProof(node trust.Identity, session ReportSession, proof workcodec.NodeReportProof) bool {
	return session.Writer == trust.Signer && session.Ref.SessionID != (work.ID{}) &&
		session.Ref.AgentID == node.AgentID && session.TargetID == node.TargetID &&
		session.Ref.TrustGeneration == node.TrustGeneration && session.Ref.EnrollmentGeneration == node.EnrollmentGeneration &&
		proof.AgentID == node.AgentID && proof.SessionID == session.Ref.SessionID &&
		session.KeyID != "" && proof.KeyID == session.KeyID &&
		session.Challenge != ([32]byte{}) && proof.Challenge == work.Digest(session.Challenge) &&
		verifySignature(node.PublicKey, proof.Evidence)
}

func verifySignature(public [32]byte, evidence workcodec.SignatureEvidence) bool {
	return ed25519.Verify(public[:], evidence.Input, evidence.Signature)
}
