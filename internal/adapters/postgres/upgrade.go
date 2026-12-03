package postgres

import (
	"context"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

var ErrUpgradeFence = ports.ErrUpgradeFence

func (s *Store) UpgradeLocked(ctx context.Context, installation work.ID) (locked bool, err error) {
	err = s.withUpgrade(ctx, installation, func(tx pgx.Tx) error {
		return databaseError("could not read upgrade fence", tx.QueryRow(ctx,
			"SELECT upgrade_failed_locked FROM installations WHERE id=$1", postgresID(installation)).Scan(&locked))
	})
	return locked, err
}

// SetUpgradeFence commits the write hold and its matching audit event together.
func (s *Store) SetUpgradeFence(ctx context.Context, installation, attempt work.ID,
	action, version, stage string, expected, next, beginning bool) error {
	if attempt == (work.ID{}) {
		return ErrUpgradeFence
	}
	return s.withUpgrade(ctx, installation, func(tx pgx.Tx) error {
		installationID := postgresID(installation)
		result, err := tx.Exec(ctx, `UPDATE installations SET upgrade_failed_locked=$2
			WHERE id=$1 AND upgrade_failed_locked=$3
			AND (NOT $4::boolean OR NOT (restore_locked OR issuance_lock_reason IS NOT DISTINCT FROM 'cp-history-regressed'))`,
			installationID, next, expected, beginning)
		if err != nil {
			return databaseError("could not update upgrade fence", err)
		}
		if result.RowsAffected() != 1 {
			return ErrUpgradeFence
		}
		return insertUpgradeAudit(ctx, tx, installation, attempt, action, version, stage)
	})
}

// RecordUpgradeRejection records a failure before the host holds installation writes.
func (s *Store) RecordUpgradeRejection(ctx context.Context, installation, attempt work.ID, action, version, stage string) error {
	return s.withUpgrade(ctx, installation, func(tx pgx.Tx) error {
		return insertUpgradeAudit(ctx, tx, installation, attempt, action, version, stage)
	})
}

func insertUpgradeAudit(ctx context.Context, tx pgx.Tx, installation, attempt work.ID, action, version, stage string) error {
	_, err := tx.Exec(ctx, `INSERT INTO installation_audit (installation_id,request_id,action,decision,safe_fields)
		VALUES ($1,$2,$3,'local-root',jsonb_build_object('version',$4::text,'stage',$5::text))`,
		postgresID(installation), postgresID(attempt), action, version, stage)
	return databaseError("could not record upgrade audit", err)
}

func (s *Store) withUpgrade(ctx context.Context, installation work.ID, run func(pgx.Tx) error) error {
	if s.role != Recovery || installation == (work.ID{}) {
		return ErrUpgradeFence
	}
	return s.inTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := sqlgen.New(tx).BindInstallation(ctx, postgresID(installation)); err != nil {
			return databaseError("could not bind upgrade installation", err)
		}
		if err := lockInstallationTrust(ctx, tx, installation); err != nil {
			return err
		}
		return run(tx)
	})
}

// requireUpgradeWrites refuses a new API write while a failed upgrade holds
// installation writes (UP-F-11). Only writes that narrow access stay open:
// session touch and logout, token revocation with its step-up proof, user
// updates that only narrow, login challenge cleanup and audit records.
// Everything else checks this first.
func requireUpgradeWrites(ctx context.Context, queries *sqlgen.Queries, installation work.ID) error {
	if err := queries.ShareTrustLock(ctx, postgresID(installation)); err != nil {
		return databaseError("could not lock upgrade admission", err)
	}
	state, err := queries.IdentityInstallation(ctx, postgresID(installation))
	if err != nil {
		return databaseError("could not read upgrade admission", err)
	}
	if state.UpgradeFailedLocked {
		return errcode.New(errcode.PLATFORM002, ErrUpgradeFence)
	}
	return nil
}
