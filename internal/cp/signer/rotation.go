package signer

import (
	"context"
	"time"

	"github.com/codename-dev/codename/internal/domain/trust"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/workcodec"
)

func (r *Registry) BeginRotation(ctx context.Context, peer ports.AuthenticatedAgent, generation work.Generation, slot work.ID) (workcodec.SealChallenge, error) {
	var result workcodec.SealChallenge
	err := r.withIdentity(ctx, peer, func(ctx context.Context, tx RegistrationTx, node trust.Identity, now time.Time) error {
		if !node.Authorizes(peer, generation, now, false) {
			return trust.ErrDenied
		}
		approval, err := rotationApproval(ctx, tx, slot, node, now)
		if err != nil {
			return err
		}
		challenge := existingChallenge(node, workcodec.SealRotate)
		challenge.RotationSlot = slot
		challenge.RotationMFA = approval.MFA.ChallengeID
		result, err = r.beginSeal(ctx, tx, challenge, approval.ExpiresAt)
		return err
	})
	if err != nil {
		return workcodec.SealChallenge{}, err
	}
	return result, nil
}

func (r *Registry) RotateSeal(ctx context.Context, peer ports.AuthenticatedAgent, generation work.Generation, id work.ID, proof SealProof) (work.Digest, error) {
	var result work.Digest
	err := r.withIdentity(ctx, peer, func(ctx context.Context, tx RegistrationTx, node trust.Identity, now time.Time) error {
		if !node.Authorizes(peer, generation, now, false) {
			return trust.ErrDenied
		}
		challenge, err := readChallenge(ctx, tx, id)
		if err != nil {
			return err
		}
		if challenge.Consumed {
			if !challenge.isCurrentReplacement(node, workcodec.SealRotate, proof.KeyID) ||
				challenge.EnrollmentGeneration != node.EnrollmentGeneration {
				return trust.ErrDenied
			}
			_, err = r.verifySealProof(challenge, proof)
		} else {
			err = r.completeRotation(ctx, tx, node, challenge, proof, now)
		}
		result = proof.KeyID
		return err
	})
	if err != nil {
		return work.Digest{}, err
	}
	return result, nil
}

func (r *Registry) completeRotation(ctx context.Context, tx RegistrationTx, node trust.Identity, challenge Challenge, proof SealProof, now time.Time) error {
	approval, err := rotationApproval(ctx, tx, challenge.RotationSlot, node, now)
	if err != nil {
		return err
	}
	if approval.MFA.ChallengeID != challenge.RotationMFA || approval.KeyID != proof.KeyID {
		return trust.ErrDenied
	}
	seal, err := r.checkReplacement(ctx, tx, challenge, existingChallenge(node, workcodec.SealRotate), proof, now)
	if err != nil {
		return err
	}
	node.SealingKeyID = seal.ID
	return tx.SaveIdentity(ctx, node, &seal, &ReplacementResult{ChallengeID: challenge.ID, KeyID: seal.ID})
}

func rotationApproval(ctx context.Context, tx RegistrationTx, slot work.ID, node trust.Identity, now time.Time) (trust.RotationApproval, error) {
	if slot == (work.ID{}) {
		return trust.RotationApproval{}, trust.ErrDenied
	}
	approval, err := tx.ApprovedRotation(ctx, slot)
	if err != nil {
		return trust.RotationApproval{}, err
	}
	if !approval.Allows(slot, node, now) {
		return trust.RotationApproval{}, trust.ErrDenied
	}
	return approval, nil
}
