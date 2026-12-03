package bootstrap

import (
	"context"
	"crypto/x509"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/cp/signer"
	"github.com/codename-dev/codename/internal/domain/trust"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

const (
	replaceRotate = "rotate"
	replaceReturn = "return"
)

type agentReplacementTx struct {
	agentAuthorityTx
	node trust.Identity
}

func (r agentReplacementTx) scopeFor(generation uint64) trust.EnrollmentScope {
	return trust.EnrollmentScope{Target: r.node.Target, Roles: r.node.Roles, TrustGeneration: work.Generation(generation)}
}

func (r agentReplacementTx) ApprovedRotation(ctx context.Context, slot work.ID) (trust.RotationApproval, error) {
	row, err := r.tx.ReplacementApproval(ctx, slot, replaceRotate)
	if err != nil {
		return trust.RotationApproval{}, err
	}
	if row.Trust != r.row.Trust || row.Enrollment != r.row.Enrollment ||
		row.Certificate != r.node.Current.Fingerprint || row.OldKey != r.node.SealingKeyID {
		return trust.RotationApproval{}, trust.ErrDenied
	}
	subject, err := model.NewSubject(model.SubjectID(row.Approver), model.SubjectHuman)
	if err != nil {
		return trust.RotationApproval{}, err
	}
	intent := trust.RotationIntent(slot, r.node, row.NewKey)
	intent.Digest = row.Intent
	return trust.RotationApproval{
		Writer: trust.API, SlotID: slot, Approver: subject, Intent: intent, KeyID: row.NewKey, ExpiresAt: row.ExpiresAt,
		MFA: ports.StepUpReceipt{ChallengeID: ports.ChallengeID(row.MFA), ConsumedAt: row.ConsumedMFA},
	}, nil
}

// ApprovedReturn accepts the approval of the agent's return request only when its consumed step-up
// proof binds the approveEnrollment intent recomputed from the row: the request, organization, CSR
// and the quarantine incident that the proof released.
func (r agentReplacementTx) ApprovedReturn(ctx context.Context, ref ports.EnrollmentRef) (trust.Approval, error) {
	row, err := r.tx.ReplacementApproval(ctx, work.ID(ref.OperationID), replaceReturn)
	if err != nil {
		return trust.Approval{}, err
	}
	if row.Request == (work.ID{}) || row.OldKey != r.node.SealingKeyID ||
		row.Intent != trust.EnrollmentApprovalDigest(row.Request, r.scope.Org, row.CSR, row.Incident) {
		return trust.Approval{}, trust.ErrDenied
	}
	subject, err := model.NewSubject(model.SubjectID(row.Approver), model.SubjectHuman)
	if err != nil {
		return trust.Approval{}, err
	}
	return trust.Approval{
		Writer: trust.API, EnrollmentID: row.Request, OperationID: ref.OperationID, AgentID: r.node.AgentID,
		Scope: r.scopeFor(row.Trust), Approver: subject, MFAChallengeID: ports.ChallengeID(row.MFA), MFAConsumedAt: row.ConsumedMFA,
		EnrollmentGeneration: work.Generation(row.Enrollment), CertificateFingerprint: row.Certificate,
		SealingKeyID: row.NewKey, CSRDigest: row.CSR,
	}, nil
}

func (r agentReplacementTx) RecordReturnRequest(ctx context.Context, record signer.ReturnRequestRecord) (work.ID, error) {
	return r.tx.RecordReturnRequest(ctx, r.row, postgres.ReturnRequestRow{
		CSR: record.CSR, CSRDigest: record.CSRDigest, SealKey: record.Seal.PublicKey, Lifetime: trust.ReturnRequestLifetime,
	})
}

func (r agentReplacementTx) SealingKeyUsed(ctx context.Context, key work.Digest) (bool, error) {
	return r.tx.SealingKeyUsed(ctx, key)
}

func (r agentReplacementTx) Challenge(ctx context.Context, id work.ID) (signer.Challenge, error) {
	row, err := r.tx.ReplacementChallenge(ctx, id)
	if err != nil {
		return signer.Challenge{}, err
	}
	if mac := r.authority.replacement.ChallengeNonceMAC(row.ID, row.Nonce); mac != row.NonceMAC {
		return signer.Challenge{}, trust.ErrDenied
	}
	return signer.Challenge{
		ID: row.ID, Mode: replacementMode(row.Purpose), Scope: r.scopeFor(row.Trust),
		AgentID: r.node.AgentID, EnrollmentGeneration: work.Generation(row.Enrollment),
		IdentityKey: row.IdentityKey, CertificateFingerprint: row.Certificate, PreviousSealingKeyID: row.PreviousKey,
		Nonce: row.Nonce, ExpiresAt: row.ExpiresAt, Consumed: row.Consumed, RotationSlot: row.Approval, RotationMFA: ports.ChallengeID(row.MFA),
		Replacement: signer.ReplacementResult{
			ChallengeID: id, KeyID: row.ResultKey, CSRDigest: row.ResultCSR,
			ReturnApproval: ports.EnrollmentRef{OperationID: model.OperationID(row.Approval), NodeID: r.node.AgentID},
			Certificate:    ports.Certificate{ChainDER: row.CertificateResult.Chain, ExpiresAt: row.CertificateResult.ExpiresAt},
		},
	}, nil
}

func (r agentReplacementTx) PutChallenge(ctx context.Context, challenge signer.Challenge) error {
	purpose := replaceReturn
	if challenge.Mode == agentwire.SealRotate {
		purpose = replaceRotate
	}
	return r.tx.PutReplacementChallenge(ctx, postgres.ReplacementChallengeRow{
		ID: challenge.ID, Purpose: purpose, Nonce: challenge.Nonce,
		NonceMAC:    r.authority.replacement.ChallengeNonceMAC(challenge.ID, challenge.Nonce),
		IdentityKey: challenge.IdentityKey, Certificate: challenge.CertificateFingerprint,
		PreviousKey: challenge.PreviousSealingKeyID, Enrollment: uint64(challenge.EnrollmentGeneration),
		Trust: uint64(challenge.Scope.TrustGeneration), ExpiresAt: challenge.ExpiresAt,
		Approval: challenge.RotationSlot, MFA: work.ID(challenge.RotationMFA),
	})
}

func (r agentReplacementTx) SaveIdentity(ctx context.Context, node trust.Identity, seal *trust.Seal, result *signer.ReplacementResult) error {
	if seal == nil || result == nil {
		return trust.ErrDenied
	}
	approval := work.ID(result.ReturnApproval.OperationID)
	var certificate postgres.AgentCertificateRow
	if len(result.Certificate.ChainDER) != 0 {
		chain, err := x509.ParseCertificates(result.Certificate.ChainDER)
		if err != nil || len(chain) == 0 {
			return trust.ErrDenied
		}
		certificate = postgres.AgentCertificateRow{
			Chain: result.Certificate.ChainDER, Serial: chain[0].SerialNumber.Bytes(),
			IssuedAt: node.Current.IssuedAt, ExpiresAt: result.Certificate.ExpiresAt,
		}
	} else {
		challenge, err := r.tx.ReplacementChallenge(ctx, result.ChallengeID)
		if err != nil {
			return err
		}
		approval = challenge.Approval
	}
	return r.tx.CompleteReplacement(ctx, r.row, postgres.CompleteReplacement{
		Challenge: result.ChallengeID, Approval: approval, KeyID: seal.ID, Key: seal.PublicKey,
		Enrollment: uint64(node.EnrollmentGeneration), Now: r.now, Certificate: certificate, CSR: result.CSRDigest,
	})
}

func replacementMode(purpose string) agentwire.SealMode {
	if purpose == replaceRotate {
		return agentwire.SealRotate
	}
	return agentwire.SealReturn
}

func (a agentAuthorityTx) rotation(ctx context.Context, verb cpipc.SessionVerb, req cpipc.AgentRequest) ([]byte, error) {
	if a.authority.replacement == nil || req.Session == (work.ID{}) {
		return nil, cpipc.ErrDenied
	}
	state, err := a.tx.Checkpoint(ctx, a.row)
	if err != nil {
		return nil, err
	}
	if req.Session != state.Session {
		return nil, cpipc.ErrDenied
	}
	node, err := a.trustIdentity()
	if err != nil {
		return nil, err
	}
	tx := agentReplacementTx{a, node}
	peer := a.authenticatedPeer(req.Fingerprint, node)
	if verb == cpipc.AgentRotationBegin {
		return a.beginRotation(ctx, tx, peer, req.Frame)
	}
	return a.finishRotation(ctx, tx, peer, req.Frame)
}

func (a agentAuthorityTx) beginRotation(ctx context.Context, tx agentReplacementTx, peer ports.AuthenticatedAgent, payload []byte) ([]byte, error) {
	if agentwire.Decode(payload, new(agentwire.SealingKeyRotationRequest)) != nil {
		return nil, cpipc.ErrDenied
	}
	slot, err := a.tx.FindReplacementApproval(ctx, a.row, replaceRotate, nil, nil)
	if err != nil {
		return nil, err
	}
	challenge, err := a.authority.replacement.BeginRotationInTx(ctx, tx, tx.node, peer, tx.node.TrustGeneration, slot, a.now)
	if err != nil {
		return nil, err
	}
	return agentwire.Encode(&agentwire.SealingKeyChallenge{
		ChallengeId: challenge.ID.String(), Nonce: challenge.Nonce[:], ExpiresAt: agentwire.Timestamp(challenge.ExpiresAt),
		EphemeralPublicKey: challenge.EphemeralPublicKey[:],
	})
}

func (a agentAuthorityTx) finishRotation(ctx context.Context, tx agentReplacementTx, peer ports.AuthenticatedAgent, payload []byte) ([]byte, error) {
	message := new(agentwire.SealingKeyRotation)
	if agentwire.Decode(payload, message) != nil {
		return nil, cpipc.ErrDenied
	}
	challenge, proof, err := replacementProof(message.SealingChallengeId, message.DeliveryPublicKey,
		message.DeliveryKeyId, message.DeliveryKeyProof, message.DeliveryIdentitySignature)
	if err != nil {
		return nil, err
	}
	key, err := a.authority.replacement.RotateSealInTx(ctx, tx, tx.node, peer, tx.node.TrustGeneration, challenge, proof, a.now)
	if err != nil {
		return nil, err
	}
	return agentwire.Encode(&agentwire.SealingKeyRotationResult{DeliveryKeyId: key[:], EnrollmentGeneration: a.row.Enrollment})
}

func replacementProof(id string, key, digest, possession, signature []byte) (work.ID, signer.SealProof, error) {
	challenge, err := work.ParseID(id)
	if err != nil || challenge == (work.ID{}) || len(key) != 32 || len(digest) != 32 {
		return work.ID{}, signer.SealProof{}, cpipc.ErrDenied
	}
	return challenge, signer.SealProof{PublicKey: [32]byte(key), KeyID: work.Digest(digest), Possession: possession, IdentitySignature: signature}, nil
}
