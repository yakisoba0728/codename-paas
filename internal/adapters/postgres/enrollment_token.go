package postgres

import (
	"context"
	"time"

	"github.com/codename-dev/codename/internal/domain/identity"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/jackc/pgx/v5/pgtype"
)

func (r *identityRows) insertEnrollmentToken(ctx context.Context, token identity.TokenRecord) error {
	org, target := postgresID(token.Scope.OrganizationID), postgresID(token.Enrollment.Target)
	tag, err := r.tenant.raw.Exec(ctx, `
INSERT INTO enrollments (org_id,id,target_id,requested_roles,token_mac,trust_generation,issued_at,expires_at,phase)
SELECT t.org_id,$2,t.id,$5::text[]::agent_role[],$6,$7,$8,$9,'Pending'
FROM targets AS t
LEFT JOIN servers AS s ON (s.org_id,s.id)=(t.org_id,t.server_id)
LEFT JOIN clusters AS c ON (c.org_id,c.id)=(t.org_id,t.cluster_id)
WHERE t.org_id=$1 AND
    (($4='Server' AND t.server_id=$3 AND s.decommissioned_at IS NULL AND $5::text[]::agent_role[] <@ s.roles)
     OR ($4='Cluster' AND t.runtime='kubernetes' AND c.id=$3 AND c.decommissioned_at IS NULL))`,
		org, postgresID(token.ID), target, token.Enrollment.Kind, token.Enrollment.Roles, token.MAC[:],
		signedStepGeneration(uint64(token.TrustGeneration)), token.IssuedAt, token.ExpiresAt)
	if err != nil {
		return databaseError("could not persist enrollment credential", err)
	}
	if tag.RowsAffected() != 1 {
		return errcode.RES001
	}
	if err := r.q.BindCredentialMAC(ctx, token.MAC[:]); err != nil {
		return lookupError(err)
	}
	_, err = r.tenant.raw.Exec(ctx, `
INSERT INTO enrollment_token_index (org_id,enrollment_id,token_mac) VALUES ($1,$2,$3)`,
		org, postgresID(token.ID), token.MAC[:])
	return databaseError("could not index enrollment credential", err)
}

func (r *identityRows) enrollmentTokenForRevoke(ctx context.Context, org, token pgtype.UUID) (identity.TokenRecord, error) {
	var id pgtype.UUID
	var expires time.Time
	var revoked pgtype.Timestamptz
	err := r.tenant.raw.QueryRow(ctx, `
SELECT id,expires_at,revoked_at FROM enrollments WHERE org_id=$1 AND id=$2 FOR UPDATE`, org, token).
		Scan(&id, &expires, &revoked)
	return identity.TokenRecord{ID: id.Bytes, ExpiresAt: expires, RevokedAt: revoked.Time,
		TokenSpec: identity.TokenSpec{Kind: identity.TokenEnrollment, Scope: r.credentialScope(org, pgtype.UUID{}, pgtype.UUID{})},
	}, lookupError(err)
}

func (r *identityRows) revokeEnrollmentToken(ctx context.Context, org, token pgtype.UUID, now time.Time) error {
	tag, err := r.tenant.raw.Exec(ctx, `
UPDATE enrollments SET revoked_at=$3 WHERE org_id=$1 AND id=$2 AND revoked_at IS NULL`, org, token, now)
	return requireWrite(tag.RowsAffected(), err)
}

// checkConnectorEnrollment relies on the organization row lock taken for enrollment approval.
func (db *tenantTx) checkConnectorEnrollment(ctx context.Context, enrollment pgtype.UUID) error {
	var occupied bool
	err := db.raw.QueryRow(ctx, `
SELECT EXISTS (
    SELECT FROM enrollments e JOIN targets t ON (t.org_id,t.id)=(e.org_id,e.target_id)
    WHERE e.org_id=$1 AND e.id=$2 AND t.runtime='kubernetes' AND e.agent_id IS NULL
      AND (EXISTS (SELECT FROM agents a WHERE (a.org_id,a.target_id)=(e.org_id,e.target_id)
                     AND a.approved_at IS NOT NULL AND a.revoked_at IS NULL
                     AND 'cluster-connector'::agent_role=ANY(a.approved_roles))
        OR EXISTS (SELECT FROM enrollments approved WHERE (approved.org_id,approved.target_id)=(e.org_id,e.target_id)
                     AND approved.phase='Approved' AND approved.agent_id IS NULL AND approved.revoked_at IS NULL
                     AND approved.expires_at>statement_timestamp()))
)`, db.org(), enrollment).Scan(&occupied)
	if err != nil {
		return databaseError("could not verify connector enrollment availability", err)
	}
	if occupied {
		return errcode.RES002
	}
	return nil
}
