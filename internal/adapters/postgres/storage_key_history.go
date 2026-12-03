package postgres

import (
	"context"
	"errors"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

var errStorageKeyHistory = errors.New("worker key manifest does not preserve stored key history")

// RecordStorageKeyHistory verifies and appends public key IDs before the worker acknowledges a manifest.
func (s *Store) RecordStorageKeyHistory(ctx context.Context, installation work.ID, keys map[ports.SecretPurpose]ports.SecretKeyIDs) error {
	if s.role != Worker || installation == (work.ID{}) || (s.installation != (work.ID{}) && s.installation != installation) {
		return ErrRoleConnection
	}
	var purposes, ids []string
	var retired []bool
	for purpose, set := range keys {
		purposes = append(purposes, string(purpose))
		ids = append(ids, set.Active)
		retired = append(retired, false)
		for _, id := range set.Retired {
			purposes = append(purposes, string(purpose))
			ids = append(ids, id)
			retired = append(retired, true)
		}
	}
	return s.inTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		local := postgresID(installation)
		if err := sqlgen.New(tx).BindInstallation(ctx, local); err != nil {
			return databaseError("could not bind key history installation", err)
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('codename.storage-keys:' || $1::uuid::text, 0))`, local); err != nil {
			return databaseError("could not lock storage key history", err)
		}
		var preserves bool
		err := tx.QueryRow(ctx, `SELECT NOT EXISTS (
			SELECT FROM storage_key_history h WHERE h.installation_id = $1 AND NOT EXISTS (
				SELECT FROM unnest($2::text[], $3::text[], $4::boolean[]) AS incoming(purpose, key_id, retired)
				WHERE incoming.purpose = h.purpose AND incoming.key_id = h.key_id
				  AND (NOT h.retired OR incoming.retired)
			))`, local, purposes, ids, retired).Scan(&preserves)
		if err != nil {
			return databaseError("could not read storage key history", err)
		}
		if !preserves {
			return errStorageKeyHistory
		}
		_, err = tx.Exec(ctx, `INSERT INTO storage_key_history (installation_id, purpose, key_id, retired)
			SELECT $1, purpose, key_id, retired FROM unnest($2::text[], $3::text[], $4::boolean[]) AS incoming(purpose, key_id, retired)
			ON CONFLICT DO NOTHING`, local, purposes, ids, retired)
		return databaseError("could not append storage key history", err)
	})
}
