package bootstrap

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/cp/signer"
	"github.com/codename-dev/codename/internal/domain/trust"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

func (a agentAuthority) auditEnrollment(ctx context.Context, attempt cpipc.EnrollmentAttempt) error {
	switch attempt.Procedure {
	case "Enroll", "Return", "unknown":
		return a.store.RecordEnrollmentAttempt(ctx, a.installation, attempt.Procedure, attempt.Admitted)
	default:
		return cpipc.ErrDenied
	}
}

func (a agentAuthority) Return(ctx context.Context, req *agentwire.ReturnRequest) (_ *agentwire.ReturnResponse, err error) {
	defer func() { err = enrollmentEnd(err) }()
	if a.replacement == nil {
		return nil, cpipc.ErrDenied
	}
	if poll := req.GetPoll(); poll != nil {
		result, err := a.pollEnrollment(ctx, poll)
		if err != nil {
			return nil, err
		}
		return &agentwire.ReturnResponse{Output: &agentwire.ReturnResponseResult{Result: result}}, nil
	}
	identity := req.GetIdentity()
	input := req.GetProof()
	if input != nil {
		identity = input.GetIdentity()
	}
	scope, err := a.returnScope(identity)
	if err != nil {
		return nil, err
	}
	var response *agentwire.ReturnResponse
	var recorded bool
	err = a.store.InAgentTx(ctx, scope, false, func(db *postgres.AgentTx) error {
		row, err := db.ReturningIdentity(ctx)
		if err != nil {
			return err
		}
		active := agentAuthorityTx{authority: a, scope: scope, tx: db, row: row, now: time.Now().UTC()}
		node, err := active.returningNode(identity.TrustGeneration)
		if err != nil {
			return err
		}
		peer := active.authenticatedPeer(work.Digest(identity.PreviousFingerprint), node)
		peer.EnrollmentGeneration = work.Generation(identity.EnrollmentGeneration)
		response, err = active.returnResult(ctx, agentReplacementTx{active, node}, peer, input)
		// Commit the recorded request; the node keeps its staged CSR and retries until a person approves.
		recorded = errors.Is(err, errReturnRecorded)
		if recorded {
			return nil
		}
		return err
	})
	if recorded || errors.Is(err, postgres.ErrNotFound) || errors.Is(err, trust.ErrDenied) {
		return nil, cpipc.ErrDenied
	}
	return response, err
}

// returningNode is the identity with which an expired node returns: every agent role returns
// with the same agent ID and identity key under its trust generation (D-028 5항, A20).
func (a agentAuthorityTx) returningNode(trustGeneration uint64) (trust.Identity, error) {
	if a.row.Trust != trustGeneration {
		return trust.Identity{}, cpipc.ErrDenied
	}
	return a.trustIdentity()
}

// errReturnRecorded reports a verified return without an approval whose request now waits for a person.
var errReturnRecorded = errors.New("agent return request recorded for approval")

func (a agentAuthority) returnScope(identity *agentwire.ReturnIdentity) (postgres.AgentScope, error) {
	if identity == nil || identity.InstallationId != a.installation.String() || len(identity.PreviousFingerprint) != sha256.Size ||
		identity.EnrollmentGeneration == 0 || identity.TrustGeneration == 0 {
		return postgres.AgentScope{}, cpipc.ErrDenied
	}
	org, orgErr := work.ParseID(identity.OrgId)
	agent, agentErr := work.ParseID(identity.AgentId)
	if orgErr != nil || agentErr != nil || org == (work.ID{}) || agent == (work.ID{}) {
		return postgres.AgentScope{}, cpipc.ErrDenied
	}
	return postgres.AgentScope{Installation: a.installation, Org: org, Agent: agent}, nil
}

func (a agentAuthorityTx) returnResult(ctx context.Context, tx agentReplacementTx, peer ports.AuthenticatedAgent, message *agentwire.ReturnProof) (*agentwire.ReturnResponse, error) {
	if message == nil {
		challenge, err := a.authority.replacement.BeginReturnInTx(ctx, tx, tx.node, peer, tx.node.TrustGeneration, a.now)
		if err != nil {
			return nil, err
		}
		return &agentwire.ReturnResponse{Output: &agentwire.ReturnResponseChallenge{Challenge: &agentwire.ReturnChallenge{
			ChallengeId: challenge.ID.String(), Nonce: challenge.Nonce[:], ExpiresAt: agentwire.Timestamp(challenge.ExpiresAt),
			SealingEphemeralPublicKey: challenge.EphemeralPublicKey[:],
		}}}, nil
	}
	result, err := a.finishReturn(ctx, tx, peer, message)
	if err != nil {
		return nil, err
	}
	return &agentwire.ReturnResponse{Output: &agentwire.ReturnResponseResult{Result: result}}, nil
}

func (a agentAuthorityTx) finishReturn(ctx context.Context, tx agentReplacementTx, peer ports.AuthenticatedAgent, message *agentwire.ReturnProof) (*agentwire.EnrollmentResult, error) {
	id, proof, err := replacementProof(message.ChallengeId, message.DeliveryPublicKey, message.DeliveryKeyId,
		message.DeliveryKeyProof, message.DeliveryIdentitySignature)
	if err != nil || len(message.CsrDer) == 0 || len(message.CsrDer) > 8192 {
		return nil, cpipc.ErrDenied
	}
	challenge, err := tx.Challenge(ctx, id)
	if err != nil {
		return nil, err
	}
	request := signer.ReturnRequest{
		Peer: peer, TrustGeneration: tx.node.TrustGeneration, Approval: challenge.Replacement.ReturnApproval,
		CSR: ports.KeyProof(secretvalue.New(message.CsrDer)), ChallengeID: id, Seal: proof,
	}
	if !challenge.Consumed {
		digest := sha256.Sum256(message.CsrDer)
		approval, err := a.tx.FindReplacementApproval(ctx, a.row, replaceReturn, proof.KeyID[:], digest[:])
		if errors.Is(err, postgres.ErrNotFound) {
			if _, err := a.authority.replacement.RequestReturnInTx(ctx, tx, tx.node, request, a.now); err != nil {
				return nil, err
			}
			return nil, errReturnRecorded
		}
		if err != nil {
			return nil, err
		}
		request.Approval = ports.EnrollmentRef{OperationID: model.OperationID(approval), NodeID: a.scope.Agent}
	}
	cert, err := a.authority.replacement.ReturnInTx(ctx, tx, tx.node, request, a.now)
	if err != nil {
		return nil, err
	}
	return enrollmentCertificate(a.scope.Agent, peer.EnrollmentGeneration+1, tx.node.TrustGeneration, proof.KeyID, cert)
}

func enrollmentCertificate(agent work.ID, generation, trust work.Generation, key work.Digest, certificate ports.Certificate) (*agentwire.EnrollmentResult, error) {
	certs, err := x509.ParseCertificates(certificate.ChainDER)
	if err != nil || len(certs) == 0 {
		return nil, cpipc.ErrUnavailable
	}
	chain := make([][]byte, len(certs))
	for i, cert := range certs {
		chain[i] = cert.Raw
	}
	return &agentwire.EnrollmentResult{
		State: agentwire.EnrollmentIssued, AgentId: agent.String(), EnrollmentGeneration: uint64(generation),
		TrustGeneration: uint64(trust), DeliveryKeyId: key[:], CertificateChainDer: chain,
		CertificateExpiresAt: agentwire.Timestamp(certificate.ExpiresAt),
	}, nil
}
