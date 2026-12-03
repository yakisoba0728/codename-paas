package postgres

import (
	"context"

	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5/pgtype"
)

func (tx *tenantTx) SecretVersion(ctx context.Context, version ports.ID) (ports.SecretVersionRef, error) {
	if tx.raw == nil {
		return ports.SecretVersionRef{}, ErrRowsUnavailable
	}
	scope := tx.session.scope.Ref()
	var id pgtype.UUID
	ref := ports.SecretVersionRef{VersionID: version}
	err := tx.raw.QueryRow(ctx, secretVersionSQL, postgresID(scope.OrganizationID), postgresID(version),
		postgresID(scope.ProjectID), postgresID(scope.EnvironmentID)).Scan(&id, &ref.Purpose)
	if err != nil {
		return ports.SecretVersionRef{}, rowError("could not read the scoped secret version", err)
	}
	ref.SecretID = ports.ID(id.Bytes)
	return ref, nil
}

const secretVersionSQL = `
SELECT v.secret_id, v.purpose
FROM secret_versions v JOIN secret_refs r ON v.org_id = r.org_id AND v.secret_id = r.id
WHERE v.org_id = $1 AND v.id = $2 AND v.revoked_at IS NULL AND r.archived_at IS NULL AND NOT r.needs_review
  AND r.project_id IS NOT DISTINCT FROM $3::uuid AND r.environment_id IS NOT DISTINCT FROM $4::uuid`
