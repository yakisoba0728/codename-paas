package postgres

import (
	"context"
	"errors"
	"math"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// ConfigureHeldQuarantineChecker installs the worker's signer-backed read before dispatch starts.
func (store *Store) ConfigureHeldQuarantineChecker(checker ports.IdentityQuarantineChecker) {
	store.heldQuarantine = checker
}

// HeldIdentityQuarantined exposes only the active state of the named identity generation.
func (store *Store) HeldIdentityQuarantined(installation work.ID) ports.IdentityQuarantineChecker {
	return func(ctx context.Context, identity ports.IdentityQuarantineRef) (bool, error) {
		if store.role != Signer || identity.InstallationID != installation || !validHeldQuarantineIdentity(identity) {
			return false, ErrTenantScope
		}
		var active bool
		err := store.inTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
			if err := sqlgen.New(tx).BindWorkerScope(ctx, sqlgen.BindWorkerScopeParams{
				OrgID: postgresID(identity.OrganizationID), InstallationID: postgresID(installation),
			}); err != nil {
				return err
			}
			var err error
			active, err = heldIdentityQuarantined(ctx, tx, identity)
			return err
		})
		return active, err
	}
}

func validHeldQuarantineIdentity(identity ports.IdentityQuarantineRef) bool {
	return identity.InstallationID != (work.ID{}) && identity.OrganizationID != (work.ID{}) && identity.AgentID != (work.ID{}) &&
		identity.TrustGeneration > 0 && identity.TrustGeneration <= math.MaxInt64 &&
		identity.EnrollmentGeneration > 0 && identity.EnrollmentGeneration <= math.MaxInt64
}

func heldIdentityQuarantined(ctx context.Context, tx pgx.Tx, identity ports.IdentityQuarantineRef) (bool, error) {
	var active bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM agent_identity_quarantines q
WHERE (q.installation_id,q.org_id,q.agent_id,q.trust_generation,q.enrollment_generation)=($1,$2,$3,$4,$5) AND q.released_at IS NULL)`,
		postgresID(identity.InstallationID), postgresID(identity.OrganizationID), postgresID(identity.AgentID),
		signedStepGeneration(uint64(identity.TrustGeneration)), signedStepGeneration(uint64(identity.EnrollmentGeneration))).Scan(&active)
	return active, databaseError("could not check held agent quarantine", err)
}

func (tx *AgentTx) ActiveQuarantine(ctx context.Context, ref ports.IdentityQuarantineRef) (ports.IdentityQuarantine, bool, error) {
	if !tx.matchesQuarantineScope(ref) {
		return ports.IdentityQuarantine{}, false, ErrTenantScope
	}
	record := ports.IdentityQuarantine{Ref: ref}
	var incident pgtype.UUID
	var previous, current []byte
	err := tx.tx.QueryRow(ctx, `
SELECT incident_id, detected_at, previous_certificate_fingerprint::bytea, previous_remote_address, incoming_certificate_fingerprint::bytea, incoming_remote_address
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
	if err := lockAgentIdentity(ctx, tx.tx, ref.InstallationID, ref.OrganizationID, ref.AgentID); err != nil {
		return err
	}
	_, err := tx.tx.Exec(ctx, `
WITH inserted AS (
INSERT INTO agent_identity_quarantines (installation_id, org_id, agent_id, enrollment_generation, trust_generation,
    previous_certificate_fingerprint, previous_remote_address, incoming_certificate_fingerprint, incoming_remote_address)
SELECT $1, a.org_id, a.id, a.enrollment_generation, a.trust_generation, $6, $7, $8, $9
FROM agents AS a JOIN organizations AS o ON (o.id,o.installation_id)=(a.org_id,$1)
WHERE (a.org_id,a.id,a.enrollment_generation,a.trust_generation)=($2,$3,$4,$5)
ON CONFLICT (org_id, agent_id, enrollment_generation, trust_generation) WHERE released_at IS NULL DO NOTHING
RETURNING org_id, incident_id, agent_id
)
INSERT INTO audit_events (org_id, public_id, request_id, action, result, safe_fields)
SELECT org_id, gen_random_uuid(), incident_id, 'agent.identity.quarantine', 'allowed',
    jsonb_build_object('incidentId', incident_id, 'agentId', agent_id) FROM inserted`,
		postgresID(ref.InstallationID), postgresID(ref.OrganizationID), postgresID(ref.AgentID),
		signedStepGeneration(uint64(ref.EnrollmentGeneration)), signedStepGeneration(uint64(ref.TrustGeneration)),
		record.Previous.CertificateFingerprint[:], record.Previous.Address, record.New.CertificateFingerprint[:], record.New.Address)
	return databaseError("could not record agent quarantine", err)
}

func (tx *AgentTx) matchesQuarantineScope(ref ports.IdentityQuarantineRef) bool {
	return tx.scope == (AgentScope{Installation: ref.InstallationID, Org: ref.OrganizationID, Agent: ref.AgentID}) &&
		ref.EnrollmentGeneration > 0 && ref.TrustGeneration > 0
}

func lockAgentIdentity(ctx context.Context, tx pgx.Tx, installation, org, agent work.ID) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended(
		'codename.agent-identity:' || $1::uuid::text || ':' || $2::uuid::text || ':' || $3::uuid::text, 0))`,
		postgresID(installation), postgresID(org), postgresID(agent))
	return databaseError("could not lock agent identity", err)
}
