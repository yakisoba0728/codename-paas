package postgres

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/codename-dev/codename/internal/domain/recovery"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

type RecoveryProviderWork struct {
	Account, Target, Group, Remote ports.ID
	AccountName                    string
	Purpose                        ports.SecretPurpose
	Credential                     ports.SecretVersionRef
	Payload                        ports.StorageCiphertext
}

func (store *Store) RecoveryProviderWork(ctx context.Context, key ports.StepKey) (RecoveryProviderWork, bool, error) {
	var result RecoveryProviderWork
	var found bool
	err := store.inWorkerTx(ctx, key.OrganizationID, func(tx pgx.Tx, q *sqlgen.Queries) error {
		if err := q.ShareTrustLock(ctx, postgresID(store.installation)); err != nil {
			return err
		}
		var action string
		var raw []byte
		err := tx.QueryRow(ctx, recoveryProviderLeaseSQL, postgresID(key.OrganizationID), postgresID(work.ID(key.OperationID)),
			postgresID(store.installation), key.TrustGeneration).Scan(&action, &raw)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return databaseError("could not read recovery provider input", err)
		}
		var binding ProviderMaterialBinding
		if json.Unmarshal(raw, &binding) != nil || !binding.matches(key, action) {
			return errcode.SECRET001
		}
		if err := checkRecoveryJob(ctx, tx, recoveryProviderJob(store.installation, key.TrustGeneration, key.OrganizationID, binding.Account)); err != nil {
			return err
		}
		result, err = readRecoveryProviderCredential(ctx, tx, key.OrganizationID, binding)
		found = err == nil
		return err
	})
	return result, found, err
}

func readRecoveryProviderCredential(ctx context.Context, tx pgx.Tx, org ports.ID, material ProviderMaterialBinding) (RecoveryProviderWork, error) {
	work := RecoveryProviderWork{Account: material.Account, Target: material.Target, Purpose: material.Version.Purpose}
	orgID, account, target := postgresID(org), postgresID(material.Account), postgresID(material.Target)
	err := tx.QueryRow(ctx, `SELECT a.provider_account_id,v.secret_id,v.id,v.purpose,c.key_id,c.ciphertext
		FROM provider_accounts a JOIN secret_versions v ON (v.org_id,v.id,v.purpose)=(a.org_id,a.credential_version_id,a.credential_purpose)
		JOIN secret_payloads c ON (c.org_id,c.version_id,c.purpose)=(v.org_id,v.id,v.purpose)
		WHERE a.org_id=$1 AND a.id=$2 AND v.revoked_at IS NULL AND v.purpose=$3`,
		orgID, account, credentialPurpose(material.Version.Purpose)).Scan(&work.AccountName, &work.Credential.SecretID,
		&work.Credential.VersionID, &work.Credential.Purpose, &work.Payload.KeyID, &work.Payload.Data)
	if err != nil {
		return work, errors.Join(errcode.SECRET001, err)
	}
	switch material.Version.Purpose {
	case "connector":
		err = tx.QueryRow(ctx, `SELECT group_id,remote_id FROM tunnels
			WHERE org_id=$1 AND id=$2 AND account_id=$3 AND generation=$4 AND remote_id IS NOT NULL
			AND (connector_version_id IS NOT DISTINCT FROM $5 OR connector_version_id=$6) AND phase IN ('Connected','Disconnected','Rotating')`,
			orgID, target, account, material.Generation, postgresID(material.Previous), postgresID(material.Version.VersionID)).Scan(&work.Group, &work.Remote)
	case "tailnet-join":
		var id ports.ID
		err = tx.QueryRow(ctx, `SELECT s.id FROM servers s WHERE s.org_id=$1 AND s.id=$2 AND s.generation=$3
			AND s.network_provider='tailscale' AND s.provider_account_id=$4 AND s.decommissioned_at IS NULL
			AND EXISTS (SELECT FROM provider_tailnet_tags g WHERE g.org_id=s.org_id AND g.account_id=$4 AND g.tag='tag:codename-server')`,
			orgID, target, material.Generation, account).Scan(&id)
	default:
		return work, recovery.ErrRestore
	}
	if err != nil {
		return work, errors.Join(errcode.SECRET001, err)
	}
	return work, nil
}

func credentialPurpose(issued ports.SecretPurpose) ports.SecretPurpose {
	if issued == "connector" {
		return "provider-cloudflare"
	}
	return "provider-tailscale"
}
