package postgres

import (
	"context"
	"slices"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

// RecordStorageKeyHistory appends the public key IDs of each purpose whose IDs
// keep its stored history, before the worker acknowledges them. It returns the
// purposes that would lose or downgrade a stored ID and appends nothing for them.
func (s *Store) RecordStorageKeyHistory(ctx context.Context, installation work.ID, keys map[ports.SecretPurpose]ports.SecretKeyIDs) ([]ports.SecretPurpose, error) {
	if s.role != Worker || installation == (work.ID{}) || (s.installation != (work.ID{}) && s.installation != installation) {
		return nil, ErrRoleConnection
	}
	var purposes, ids []string
	var retired, compromised []bool
	for purpose, set := range keys {
		purposes = append(purposes, string(purpose))
		ids = append(ids, set.Active)
		retired = append(retired, false)
		compromised = append(compromised, false)
		for _, id := range set.Retired {
			purposes = append(purposes, string(purpose))
			ids = append(ids, id)
			retired = append(retired, true)
			compromised = append(compromised, slices.Contains(set.Compromised, id))
		}
	}
	var rejected []ports.SecretPurpose
	err := s.inTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		local := postgresID(installation)
		if err := sqlgen.New(tx).BindInstallation(ctx, local); err != nil {
			return databaseError("could not bind key history installation", err)
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('codename.storage-keys:' || $1::uuid::text, 0))`, local); err != nil {
			return databaseError("could not lock storage key history", err)
		}
		rows, err := tx.Query(ctx, `SELECT DISTINCT h.purpose FROM storage_key_history h
			WHERE h.installation_id = $1 AND h.purpose = ANY($2::text[]) AND NOT EXISTS (
				SELECT FROM unnest($2::text[], $3::text[], $4::boolean[], $5::boolean[]) AS incoming(purpose, key_id, retired, compromised)
				WHERE incoming.purpose = h.purpose AND incoming.key_id = h.key_id
				  AND (NOT h.retired OR incoming.retired) AND (NOT h.compromised OR incoming.compromised)
			) ORDER BY h.purpose`, local, purposes, ids, retired, compromised)
		if err != nil {
			return databaseError("could not read storage key history", err)
		}
		lost, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return databaseError("could not read storage key history", err)
		}
		for _, purpose := range lost {
			rejected = append(rejected, ports.SecretPurpose(purpose))
		}
		_, err = tx.Exec(ctx, `INSERT INTO storage_key_history (installation_id, purpose, key_id, retired, compromised)
			SELECT $1, purpose, key_id, retired, compromised FROM unnest($2::text[], $3::text[], $4::boolean[], $5::boolean[]) AS incoming(purpose, key_id, retired, compromised)
			WHERE incoming.purpose <> ALL($6::text[])
			ON CONFLICT DO NOTHING`, local, purposes, ids, retired, compromised, lost)
		return databaseError("could not append storage key history", err)
	})
	if err != nil {
		return nil, err
	}
	return rejected, nil
}
