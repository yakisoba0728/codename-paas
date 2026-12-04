package postgres

import (
	"context"
	"errors"

	"github.com/codename-dev/codename/internal/domain/recovery"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/jackc/pgx/v5"
)

// WithRecoveryJob checks the job in the same trust-lock window as its admission or effect.
func (s *Store) WithRecoveryJob(ctx context.Context, job recovery.Job, run func(context.Context) error) error {
	if !job.Valid() || run == nil || !s.recoveryJobRole(job.Kind) {
		return recovery.ErrRestore
	}
	return s.inTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		q := sqlgen.New(tx)
		if err := q.BindInstallation(ctx, postgresID(job.Installation)); err != nil {
			return databaseError("could not bind recovery job installation", err)
		}
		if err := q.ShareTrustLock(ctx, postgresID(job.Installation)); err != nil {
			return databaseError("could not lock recovery job trust", err)
		}
		if err := checkRecoveryJob(ctx, tx, job); err != nil {
			return err
		}
		return run(ctx)
	})
}

func (s *Store) recoveryJobRole(kind recovery.JobKind) bool {
	if s.role == API {
		return true
	}
	switch kind {
	case recovery.ReapproveNode:
		return s.role == Signer
	case recovery.ReissueProvider:
		return s.role == Worker
	default:
		return false
	}
}

func checkRecoveryJob(ctx context.Context, tx pgx.Tx, job recovery.Job) error {
	if !job.Valid() {
		return recovery.ErrRestore
	}
	if job.Kind == recovery.ReissueProvider {
		if err := sqlgen.New(tx).BindIdentityOrganization(ctx, postgresID(job.Target.Organization)); err != nil {
			return databaseError("could not bind provider recovery organization", err)
		}
		if err := checkProviderNotRevoked(ctx, tx, job.Installation, job.Target.Organization, job.Target.ID); err != nil {
			return errors.Join(recovery.ErrRestore, errcode.PROVIDER001, err)
		}
	}
	var allowed bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (
		SELECT FROM recovery_targets t JOIN installations i ON i.id=t.installation_id
		WHERE t.installation_id=$1 AND t.target_kind=$2 AND t.org_id=$3 AND t.target_id=$4 AND t.excluded_at IS NULL
		AND i.trust_generation=$5 AND NOT i.upgrade_failed_locked
		AND (i.restore_locked OR i.issuance_lock_reason='cp-history-regressed')
		AND EXISTS (SELECT FROM recovery_states r WHERE r.stage=$6 AND r.trust_generation=$5)
	)`, postgresID(job.Installation), job.Target.Kind, postgresID(job.Target.Organization), postgresID(job.Target.ID),
		job.Generation, job.Target.Kind.Stage()).Scan(&allowed)
	if err != nil {
		return databaseError("could not recheck recovery job", err)
	}
	if !allowed {
		return recovery.ErrRestore
	}
	return nil
}

// LockImportedArchive captures authoritative base evidence from the isolated restored database.
// The caller must only use it for a newly restored and verified archive.
func (s *RecoveryStore) LockImportedArchive(ctx context.Context, installation work.ID, floor work.Generation) error {
	return s.lock(ctx, installation, func(tx pgx.Tx) error {
		return lockImportedArchive(ctx, tx, installation, floor)
	})
}

func lockImportedArchive(ctx context.Context, tx pgx.Tx, installation work.ID, floor work.Generation) error {
	state, err := importedArchiveState(ctx, tx, installation, floor)
	if err != nil {
		return err
	}
	return initializeRecovery(ctx, tx, state, true)
}

func importedArchiveState(ctx context.Context, tx pgx.Tx, installation work.ID, floor work.Generation) (recovery.State, error) {
	var history recovery.History
	history.Installation = installation
	if err := tx.QueryRow(ctx, `SELECT trust_generation FROM installations WHERE id=$1`, postgresID(installation)).Scan(&history.Generation); err != nil {
		return recovery.State{}, databaseError("could not read restored installation", err)
	}
	var err error
	history.Checkpoint, err = loadCheckpointHead(ctx, tx, installation)
	if err != nil {
		return recovery.State{}, err
	}
	return recovery.LockedState(history, floor)
}

func recoveryProviderJob(key work.ID, gen work.Generation, org, target work.ID) recovery.Job {
	return recovery.Job{Kind: recovery.ReissueProvider, Installation: key, Generation: gen,
		Target: recovery.TargetRef{Kind: recovery.ProviderTarget, Organization: org, ID: target}}
}
