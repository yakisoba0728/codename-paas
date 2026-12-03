package postgres

import (
	"context"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

type ProviderVerificationMaterial struct {
	Provider, Account string
	Zones, Tags       []string
	Version           ports.SecretVersionRef
	Payload           ports.StorageCiphertext
}

func (store *Store) ReadProviderVerificationMaterial(ctx context.Context, installation, org, account work.ID) (ProviderVerificationMaterial, error) {
	var material ProviderVerificationMaterial
	if installation != store.installation || account == (work.ID{}) {
		return material, ErrTenantScope
	}
	err := store.inWorkerTx(ctx, org, func(tx pgx.Tx, _ *sqlgen.Queries) error {
		err := tx.QueryRow(ctx, `
SELECT a.provider_type,a.provider_account_id,
    COALESCE(a.requested_zone_refs, ARRAY(
       SELECT z.zone_id FROM provider_zones z WHERE (z.org_id,z.account_id)=(a.org_id,a.id) ORDER BY z.zone_id)),
    COALESCE(a.requested_tags, ARRAY(
       SELECT t.tag FROM provider_tailnet_tags t WHERE (t.org_id,t.account_id)=(a.org_id,a.id) ORDER BY t.tag)),
    v.secret_id,v.id,v.purpose,p.key_id,p.ciphertext
FROM provider_accounts a
JOIN organizations o ON o.id=a.org_id AND o.installation_id=$1
JOIN secret_versions v ON (v.org_id,v.id,v.purpose)=(a.org_id,a.credential_version_id,a.credential_purpose) AND v.revoked_at IS NULL
JOIN secret_refs r ON (r.org_id,r.id)=(v.org_id,v.secret_id) AND r.archived_at IS NULL AND NOT r.needs_review
JOIN secret_payloads p ON (p.org_id,p.version_id,p.purpose)=(v.org_id,v.id,v.purpose)
WHERE (a.org_id,a.id)=($2,$3)`, postgresID(installation), postgresID(org), postgresID(account)).
			Scan(&material.Provider, &material.Account, &material.Zones, &material.Tags, &material.Version.SecretID,
				&material.Version.VersionID, &material.Version.Purpose, &material.Payload.KeyID, &material.Payload.Data)
		if err != nil {
			return errorsOrNotFoundCode(err, "could not read scoped provider verification material")
		}
		return nil
	})
	return material, err
}
