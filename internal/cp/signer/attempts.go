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
	if a.HeldRetry.authorizes(prev, next, now) {
		return false, nil
	}
	receipt, err := workcodec.DecodeWorkReceiptProof(ports.WirePayload(a.Receipt).Bytes())
	if err != nil || !receipt.Rejected || receipt.WorkAttempt != prev.WorkAttempt ||
		!verifyReportProof(node, a.ReportSession, receipt.Report) {
		return false, trust.ErrDenied
	}
	return false, nil
}

func (p HeldRetryProof) authorizes(previous workcodec.SignedWork, next *workcodec.SignerEnvelope, now time.Time) bool {
	// RunBuild retains its independent recovery and replay rules.
	return p.Applied && p.Human && p.Retry && p.Plan != (work.ID{}) && p.Resolution != (work.ID{}) &&
		p.Org == previous.OrganizationID && p.Org == next.OrganizationID &&
		p.Parent == previous.OperationID && p.Parent == next.OperationID && p.Resolution != p.Parent &&
		p.Step == previous.Step && p.Step == next.Step && p.Digest == previous.WorkDigest && p.Digest == next.WorkDigest &&
		p.PriorAttempt == previous.Attempt && next.Attempt-p.PriorAttempt == 1 &&
		next.ResourceID == previous.ResourceID && next.ResourceGeneration == previous.ResourceGeneration &&
		next.ResourceFence == previous.ResourceFence && next.TargetID == previous.TargetID && next.AgentID == previous.AgentID &&
		previous.Action == next.Input.Action && previous.Action != work.ActionRunBuild && !now.Before(previous.ExpiresAt.Add(35*time.Second))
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
