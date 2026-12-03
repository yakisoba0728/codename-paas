package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/codename-dev/codename/internal/domain/trust"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

type AgentCertificateRow struct {
	Chain, Serial       []byte
	IssuedAt, ExpiresAt time.Time
	Revoked             bool
}

func (tx *AgentTx) PendingCertificate(ctx context.Context, identity AgentIdentityRow) (AgentCertificateRow, error) {
	return tx.readRenewalCertificate(ctx, identity, `
SELECT certificate_chain_der, serial, issued_at, expires_at, revoked_at IS NOT NULL
FROM agent_certificates
WHERE org_id=$1 AND agent_id=$2 AND trust_generation=$3 AND enrollment_generation=$4
  AND activated_at IS NULL
ORDER BY issued_at DESC, serial DESC LIMIT 1`)
}

func (tx *AgentTx) OverlappingCertificate(ctx context.Context, identity AgentIdentityRow) (AgentCertificateRow, error) {
	return tx.readRenewalCertificate(ctx, identity, `
SELECT certificate_chain_der, serial, issued_at, least(expires_at, overlap_until), false
FROM agent_certificates
WHERE org_id=$1 AND agent_id=$2 AND trust_generation=$3 AND enrollment_generation=$4
  AND revoked_at IS NULL AND overlap_until > statement_timestamp()
ORDER BY activated_at DESC, issued_at DESC, serial DESC LIMIT 1`)
}

func (tx *AgentTx) readRenewalCertificate(ctx context.Context, identity AgentIdentityRow, query string) (AgentCertificateRow, error) {
	var row AgentCertificateRow
	err := tx.tx.QueryRow(ctx, query, postgresID(tx.scope.Org), postgresID(tx.scope.Agent),
		signedStepGeneration(identity.Trust), signedStepGeneration(identity.Enrollment)).
		Scan(&row.Chain, &row.Serial, &row.IssuedAt, &row.ExpiresAt, &row.Revoked)
	if errors.Is(err, pgx.ErrNoRows) {
		return row, nil
	}
	return row, databaseError("could not read agent certificate state", err)
}

func (tx *AgentTx) InsertPendingCertificate(ctx context.Context, identity AgentIdentityRow, der, serial []byte, issued, expires time.Time) error {
	_, err := tx.tx.Exec(ctx, `
INSERT INTO agent_certificates
    (org_id,agent_id,serial,trust_generation,enrollment_generation,certificate_chain_der,issued_at,expires_at,activated_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,NULL)`, postgresID(tx.scope.Org), postgresID(tx.scope.Agent), serial,
		signedStepGeneration(identity.Trust), signedStepGeneration(identity.Enrollment), der, issued, expires)
	return databaseError("could not persist pending agent certificate", err)
}

func (tx *AgentTx) ActivateCertificate(ctx context.Context, identity AgentIdentityRow, candidate AgentCertificateRow, now time.Time) error {
	org, agent := postgresID(tx.scope.Org), postgresID(tx.scope.Agent)
	tag, err := tx.tx.Exec(ctx, `
UPDATE agent_certificates SET activated_at=$4
WHERE org_id=$1 AND agent_id=$2 AND serial=$3 AND activated_at IS NULL AND revoked_at IS NULL
  AND expires_at > $4 AND trust_generation=$5 AND enrollment_generation=$6`, org, agent, candidate.Serial, now,
		signedStepGeneration(identity.Trust), signedStepGeneration(identity.Enrollment))
	if err != nil {
		return databaseError("could not activate pending agent certificate", err)
	}
	if tag.RowsAffected() != 1 {
		return errcode.AGENT003
	}
	_, err = tx.tx.Exec(ctx, `
UPDATE agent_certificates
SET overlap_until=CASE WHEN serial=$3 AND expires_at>$4 THEN least(expires_at,$5) ELSE NULL END
WHERE org_id=$1 AND agent_id=$2 AND (serial=$3 OR overlap_until>$4)`, org, agent, identity.Serial,
		now, now.Add(trust.RenewalOverlap))
	return databaseError("could not bound previous certificate overlap", err)
}

func (tx *AgentTx) AuditRenewal(ctx context.Context, session ports.ID, event string) error {
	_, err := tx.tx.Exec(ctx, `
INSERT INTO audit_events (org_id,public_id,request_id,action,result,safe_fields)
VALUES ($1,gen_random_uuid(),$2,'agent.certificate.renewal','completed',
        jsonb_build_object('agent_id',$3::uuid,'event',$4::text))`, postgresID(tx.scope.Org), postgresID(session),
		postgresID(tx.scope.Agent), event)
	return databaseError("could not audit agent certificate renewal", err)
}
