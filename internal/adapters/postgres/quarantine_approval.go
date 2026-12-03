package postgres

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"time"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

const quarantineApproval = "releaseAgentQuarantine"

func activeQuarantine(ctx context.Context, rows *planRows, agent pgtype.UUID, generation work.Generation) (work.ID, bool, error) {
	if !agent.Valid {
		return work.ID{}, false, nil
	}
	if err := lockAgentIdentity(ctx, rows.raw, rows.session.scope.Ref().InstallationID, rows.session.scope.Ref().OrganizationID, agent.Bytes); err != nil {
		return work.ID{}, false, err
	}
	var incident pgtype.UUID
	var expired bool
	err := rows.raw.QueryRow(ctx, `
SELECT q.incident_id, certificate.expires_at <= statement_timestamp()
FROM agents a JOIN agent_identity_quarantines q
  ON (q.org_id,q.agent_id,q.trust_generation,q.enrollment_generation) =
     (a.org_id,a.id,a.trust_generation,a.enrollment_generation)
JOIN LATERAL (
    SELECT c.expires_at,c.revoked_at
    FROM agent_certificates c
    WHERE (c.org_id,c.agent_id,c.trust_generation,c.enrollment_generation) =
        (a.org_id,a.id,a.trust_generation,a.enrollment_generation)
      AND c.activated_at IS NOT NULL AND c.issued_at <= statement_timestamp()
    ORDER BY c.activated_at DESC,c.issued_at DESC,c.serial DESC LIMIT 1
) AS certificate ON certificate.revoked_at IS NULL
WHERE a.org_id=$1 AND a.id=$2 AND a.trust_generation=$3 AND a.revoked_at IS NULL AND q.released_at IS NULL`,
		rows.org(), agent, signedStepGeneration(uint64(generation))).Scan(&incident, &expired)
	if errors.Is(err, pgx.ErrNoRows) {
		return work.ID{}, false, nil
	}
	return incident.Bytes, expired, databaseError("could not find current quarantine", err)
}

func releaseQuarantine(ctx context.Context, rows *planRows, intent ports.ActionIntent,
	agent, incident work.ID, trust, policyGeneration work.Generation, receipt ports.StepUpReceipt, action string) (work.ID, error) {
	operation, err := recordQuarantineOperation(ctx, rows, intent, agent, incident, trust, policyGeneration)
	if err != nil {
		return work.ID{}, err
	}
	approver := postgresID(work.ID(rows.session.PrincipalID()))
	tag, err := rows.raw.Exec(ctx, `
UPDATE agent_identity_quarantines
SET released_at=$4, released_by=$5, release_operation_id=$6, release_mfa_challenge_id=$7
WHERE org_id=$1 AND agent_id=$2 AND incident_id=$3 AND released_at IS NULL`, rows.org(), postgresID(agent), postgresID(incident),
		timestamp(receipt.ConsumedAt), approver, postgresID(operation), postgresID(work.ID(receipt.ChallengeID)))
	if err := affected("could not release current quarantine", tag.RowsAffected(), err); err != nil {
		return work.ID{}, err
	}
	_, err = rows.raw.Exec(ctx, `
INSERT INTO audit_events (org_id, public_id, request_id, subject_actor, action, result, safe_fields, operation_id)
VALUES ($1, gen_random_uuid(), $2, $3, $4, 'allowed',
        jsonb_build_object('agentId', $5::uuid, 'incidentId', $6::uuid), $7)`,
		rows.org(), postgresID(work.ID(rows.session.TraceID())), approver, action,
		postgresID(agent), postgresID(incident), postgresID(operation))
	return operation, databaseError("could not audit quarantine release", err)
}

func (s *IdentityStore) ReleaseAgentQuarantine(ctx context.Context, scope ports.TenantScope,
	stepUp ports.StepUpAuthenticator, input ports.AgentQuarantineDecision) (ports.AgentQuarantineRelease, error) {
	var result ports.AgentQuarantineRelease
	if scope.Kind() != work.ScopeOrganization || scope.Subject().Kind() != model.SubjectHuman ||
		scope.Subject().ID() != input.Session.Subject {
		return result, errcode.AUTH002
	}
	if stepUp == nil || input.Agent == (work.ID{}) || input.Incident == (work.ID{}) || input.RequestDigest == (work.Digest{}) {
		return result, errcode.REQ006
	}
	intent := ports.ActionIntent{Action: quarantineApproval, Digest: input.RequestDigest,
		Resource: ports.ScopedResource{Scope: scope.Ref(), Resource: work.ResourceRef{ID: input.Agent}}}
	var member bool
	err := s.InTenantTx(ctx, scope, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
		if err := lockQuarantineOrganization(ctx, tx.(*tenantTx)); err != nil {
			return err
		}
		rows, err := NewPlanStore(s, nil).InTenant(tx)
		if err != nil {
			return err
		}
		bound := rows.(*planRows)
		access, trust, err := bound.enrollmentApprovalAccess(ctx, scope, intent.Resource)
		if err != nil {
			return err
		}
		member = true
		if !access.MFA {
			return errcode.AUTH003
		}
		if err := s.approveQuarantineRelease(ctx, tx, bound, stepUp, intent, input, trust, access.Generation); err != nil {
			return err
		}
		result, err = readQuarantineRelease(ctx, bound, input.Agent, input.Incident)
		return err
	})
	if !member {
		return result, s.auditEnrollmentFailure(ctx, scope, quarantineApproval, err)
	}
	code := errcode.Of(err)
	if err == nil || code == errcode.PLATFORM001 || code == errcode.PLATFORM002 {
		return result, err
	}
	return result, s.auditDeniedQuarantineRelease(ctx, scope, input.Agent, code, err)
}

func (s *IdentityStore) auditDeniedQuarantineRelease(ctx context.Context, scope ports.TenantScope,
	agent work.ID, code errcode.Code, cause error) error {
	if ports.HasRequestAudit(ctx) {
		return cause
	}
	err := s.InTenantTx(ctx, scope, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
		db := tx.(*tenantTx)
		_, err := db.raw.Exec(ctx, `
INSERT INTO audit_events (org_id, public_id, request_id, subject_actor, action, result, safe_fields)
VALUES ($1, gen_random_uuid(), $2, $3, $4, 'denied', jsonb_build_object('agentId', $5::uuid, 'code', $6::text))`,
			db.org(), postgresID(work.ID(tx.Session().TraceID())), postgresID(work.ID(scope.Subject().ID())), quarantineApproval,
			postgresID(agent), string(code))
		return databaseError("could not audit denied quarantine release", err)
	})
	if err != nil {
		return errcode.New(errcode.PLATFORM001, err)
	}
	return cause
}

func (s *IdentityStore) approveQuarantineRelease(ctx context.Context, tx ports.TenantTx, rows *planRows,
	stepUp ports.StepUpAuthenticator, intent ports.ActionIntent, input ports.AgentQuarantineDecision, trust, policyGeneration work.Generation) error {
	digest := scopedEnrollmentDigest(input.Agent, input.RequestDigest)
	replayed, err := s.FindTokenReplay(ctx, tx, quarantineApproval, input.IdempotencyKey, digest)
	if err != nil || replayed != (work.ID{}) {
		return err
	}
	incident, expired, err := activeQuarantine(ctx, rows, postgresID(input.Agent), trust)
	if err != nil {
		return err
	}
	if incident != input.Incident || expired {
		return errcode.PLAN003
	}
	receipt, err := stepUp.ConsumeInTx(ctx, tx, input.Session, intent, input.Proof)
	if err != nil {
		return err
	}
	operation, err := releaseQuarantine(ctx, rows, intent, input.Agent, incident, trust, policyGeneration, receipt, quarantineApproval)
	if err != nil {
		return err
	}
	return s.RecordTokenReplay(ctx, tx, quarantineApproval, input.IdempotencyKey, digest, operation)
}

func fleetQuarantine(raw []byte) *ports.IdentityQuarantine {
	var fields struct {
		ID                                  work.ID
		DetectedAt                          time.Time
		PreviousFingerprint, NewFingerprint string
		PreviousAddress, NewAddress         netip.Addr
	}
	if json.Unmarshal(raw, &fields) != nil || fields.ID == (work.ID{}) {
		return nil
	}
	previous, _ := hex.DecodeString(fields.PreviousFingerprint)
	current, _ := hex.DecodeString(fields.NewFingerprint)
	return &ports.IdentityQuarantine{ID: fields.ID, DetectedAt: fields.DetectedAt,
		Previous: ports.IdentityConnection{CertificateFingerprint: work.Digest(previous), Address: fields.PreviousAddress},
		New:      ports.IdentityConnection{CertificateFingerprint: work.Digest(current), Address: fields.NewAddress}}
}
