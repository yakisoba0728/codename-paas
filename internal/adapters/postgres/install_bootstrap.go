package postgres

import (
	"context"
	"crypto/ed25519"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/jackc/pgx/v5"
)

type InitialInstallation struct {
	ID                        work.ID
	Access, Isolation, Origin string
	WorkKeyID                 string
	WorkPublicKey             ed25519.PublicKey
	WorkKeyExpiresAt          time.Time
}

// InitializeInstallation creates the only installation and its first work key in one transaction.
func (s *Store) InitializeInstallation(ctx context.Context, install InitialInstallation) error {
	if s.role != Recovery || install.ID == (work.ID{}) || len(install.WorkPublicKey) != ed25519.PublicKeySize {
		return ErrPoolConfiguration
	}
	return s.inTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := bindRecoveryTransaction(ctx, tx, install.ID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO installations (id, access_profile, isolation_profile, management_origin, issuance_locked)
			VALUES ($1, $2, $3, $4, false)`, postgresID(install.ID), install.Access, install.Isolation, install.Origin)
		if err != nil {
			return databaseError("could not create initial installation", err)
		}
		_, err = tx.Exec(ctx, `INSERT INTO trust_keys (installation_id, key_id, purpose, trust_generation, public_key, not_before, expires_at)
			VALUES ($1, $2, 'work-signing', 1, $3, now(), $4)`,
			postgresID(install.ID), install.WorkKeyID, []byte(install.WorkPublicKey), install.WorkKeyExpiresAt)
		return databaseError("could not register initial work signing key", err)
	})
}
