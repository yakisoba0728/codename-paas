package postgres

import (
	"context"
	"errors"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

func (tx *AgentTx) ActiveQuarantine(ctx context.Context, ref ports.IdentityQuarantineRef) (ports.IdentityQuarantine, bool, error) {
	if !tx.matchesQuarantineScope(ref) {
		return ports.IdentityQuarantine{}, false, ErrTenantScope
	}
	record := ports.IdentityQuarantine{Ref: ref}
	var incident pgtype.UUID
	var previous, current []byte
	err := tx.tx.QueryRow(ctx, `
SELECT id, detected_at, previous_fingerprint::bytea, previous_address, new_fingerprint::bytea, new_address
FROM agent_identity_quarantines
WHERE org_id=$1 AND agent_id=$2 AND enrollment_generation=$3 AND trust_generation=$4 AND released_at IS NULL`,
		postgresID(ref.OrganizationID), postgresID(ref.AgentID), signedStepGeneration(uint64(ref.EnrollmentGeneration)),
		signedStepGeneration(uint64(ref.TrustGeneration))).
		Scan(&incident, &record.DetectedAt, &previous, &record.Previous.Address, &current, &record.New.Address)
	if errors.Is(err, pgx.ErrNoRows) {
		return ports.IdentityQuarantine{}, false, nil
	}
	if err != nil {
		return ports.IdentityQuarantine{}, false, databaseError("could not read agent quarantine", err)
	}
	record.ID = incident.Bytes
	record.Previous.CertificateFingerprint, record.New.CertificateFingerprint = work.Digest(previous), work.Digest(current)
	return record, true, nil
}

func (tx *AgentTx) RecordQuarantine(ctx context.Context, record ports.IdentityQuarantine) error {
	ref := record.Ref
	if !tx.matchesQuarantineScope(ref) {
		return ErrTenantScope
	}
	_, err := tx.tx.Exec(ctx, `
WITH inserted AS (
INSERT INTO agent_identity_quarantines (installation_id, org_id, agent_id, enrollment_generation, trust_generation,
    previous_fingerprint, previous_address, new_fingerprint, new_address)
SELECT $1, a.org_id, a.id, a.enrollment_generation, a.trust_generation, $6, $7, $8, $9
FROM agents AS a JOIN organizations AS o ON (o.id,o.installation_id)=(a.org_id,$1)
WHERE (a.org_id,a.id,a.enrollment_generation,a.trust_generation)=($2,$3,$4,$5)
ON CONFLICT (org_id, agent_id, enrollment_generation, trust_generation) WHERE released_at IS NULL DO NOTHING
RETURNING org_id, id, agent_id
)
INSERT INTO audit_events (org_id, public_id, request_id, action, result, safe_fields)
SELECT org_id, gen_random_uuid(), id, 'agent.identity.quarantine', 'allowed',
    jsonb_build_object('incidentId', id, 'agentId', agent_id) FROM inserted`,
		postgresID(ref.InstallationID), postgresID(ref.OrganizationID), postgresID(ref.AgentID),
		signedStepGeneration(uint64(ref.EnrollmentGeneration)), signedStepGeneration(uint64(ref.TrustGeneration)),
		record.Previous.CertificateFingerprint[:], record.Previous.Address, record.New.CertificateFingerprint[:], record.New.Address)
	return databaseError("could not record agent quarantine", err)
}

func (tx *AgentTx) matchesQuarantineScope(ref ports.IdentityQuarantineRef) bool {
	return tx.scope == (AgentScope{Installation: ref.InstallationID, Org: ref.OrganizationID, Agent: ref.AgentID}) &&
		ref.EnrollmentGeneration > 0 && ref.TrustGeneration > 0
}
