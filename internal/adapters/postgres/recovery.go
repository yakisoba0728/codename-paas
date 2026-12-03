package postgres

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"

	"github.com/codename-dev/codename/internal/domain/recovery"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/jackc/pgx/v5"
)

type RecoveryStore struct {
	store   *Store
	effects func(pgx.Tx) recovery.Effects
}

func NewRecoveryStore(store *Store, effects func(pgx.Tx) recovery.Effects) (*RecoveryStore, error) {
	if store == nil || store.role != Recovery || effects == nil {
		return nil, recovery.ErrRestore
	}
	return &RecoveryStore{store: store, effects: effects}, nil
}

// NewLocalRecoveryStore supplies the database-backed phases of the local recovery tool.
func NewLocalRecoveryStore(store *Store) (*RecoveryStore, error) {
	return NewRecoveryStore(store, func(pgx.Tx) recovery.Effects { return localRecoveryPhases{} })
}

type localRecoveryPhases struct{}

func (localRecoveryPhases) ReapplyDenial(context.Context, recovery.Checkpoint, recovery.SubjectKey) error {
	return recovery.ErrRestore
}
func (localRecoveryPhases) PrepareEmergency(context.Context, work.ID, string) error {
	return recovery.ErrRestore
}
func (localRecoveryPhases) InstallFence(context.Context, recovery.FenceRequest, []byte) error {
	return recovery.ErrRestore
}
func (localRecoveryPhases) ConfirmAdministrator(context.Context, work.ID) error {
	return recovery.ErrRestore
}
func (localRecoveryPhases) VerifyNodeReissuance(context.Context, work.Generation) error {
	return recovery.ErrRestore
}
func (localRecoveryPhases) VerifyProviderReissuance(context.Context, work.Generation, bool) error {
	return recovery.ErrRestore
}

// LockRestored records the initial recovery stage and holds writes before publication.
func (s *RecoveryStore) LockRestored(ctx context.Context, restored recovery.History, highestObserved work.Generation) error {
	state, err := recovery.LockedState(restored, highestObserved)
	if err != nil {
		return err
	}
	return s.initialize(ctx, state)
}

func (s *RecoveryStore) LockRegressed(ctx context.Context, restored recovery.History, highestObserved work.Generation) error {
	state, err := recovery.LockedState(restored, highestObserved)
	if err != nil {
		return err
	}
	state.Cause = recovery.HistoryRegressed
	return s.initialize(ctx, state)
}

func (s *RecoveryStore) initialize(ctx context.Context, state recovery.State) error {
	return s.lock(ctx, state.Installation, func(tx pgx.Tx) error {
		return initializeRecovery(ctx, tx, state, false)
	})
}

func initializeRecovery(ctx context.Context, tx pgx.Tx, state recovery.State, imported bool) error {
	hold, err := tx.Exec(ctx, `UPDATE installations SET restore_locked = restore_locked OR $3 = 'restore', issuance_locked = true
		WHERE id = $1 AND trust_generation = $2 AND ($3 = 'restore' OR issuance_lock_reason = $3)`,
		postgresID(state.Installation), state.Generation, string(state.Cause))
	if err != nil {
		return databaseError("could not lock restored installation", err)
	}
	if hold.RowsAffected() != 1 {
		return recovery.ErrRestore
	}
	args := recoveryArgs(state)
	saved, err := tx.Exec(ctx, `INSERT INTO recovery_states
		(installation_id,cause,stage,trust_generation,floor_generation,checkpoint_sequence,checkpoint_generation,checkpoint_digest,emergency)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
		ON CONFLICT (installation_id) DO UPDATE SET cause=EXCLUDED.cause, stage=EXCLUDED.stage,
			trust_generation=EXCLUDED.trust_generation, floor_generation=EXCLUDED.floor_generation,
			checkpoint_sequence=EXCLUDED.checkpoint_sequence, checkpoint_generation=EXCLUDED.checkpoint_generation,
			checkpoint_digest=EXCLUDED.checkpoint_digest, emergency=EXCLUDED.emergency, updated_at=clock_timestamp()
		WHERE recovery_states.stage = 'unlocked' OR $10::boolean`, append(args, imported)...)
	if err != nil {
		return databaseError("could not initialize recovery state", err)
	}
	if saved.RowsAffected() != 1 {
		return recovery.ErrRestore
	}
	_, err = tx.Exec(ctx, `DELETE FROM recovery_targets WHERE installation_id=$1`, postgresID(state.Installation))
	return databaseError("could not reset recovery targets", err)
}

func (s *RecoveryStore) Replay(ctx context.Context, installation work.ID, expected recovery.Head, entries []recovery.Checkpoint, key ed25519.PublicKey) error {
	return recovery.ReplayVerified(ctx, recovery.Store(s), installation, expected, entries, key)
}

func (s *RecoveryStore) InRecovery(ctx context.Context, installation work.ID,
	run func(context.Context, recovery.Tx, recovery.State) error) error {
	return s.lock(ctx, installation, func(tx pgx.Tx) error {
		current, err := loadRecoveryState(ctx, tx, installation)
		if err != nil {
			return err
		}
		effects := s.effects(tx)
		if effects == nil {
			return recovery.ErrRestore
		}
		return run(ctx, &recoveryTx{Effects: effects, tx: tx, current: current}, current)
	})
}

func (s *RecoveryStore) lock(ctx context.Context, installation work.ID, run func(pgx.Tx) error) error {
	if installation == (work.ID{}) {
		return recovery.ErrRestore
	}
	return s.store.inTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := sqlgen.New(tx).BindInstallation(ctx, postgresID(installation)); err != nil {
			return databaseError("could not bind recovery installation", err)
		}
		if err := lockInstallationTrust(ctx, tx, installation); err != nil {
			return err
		}
		return run(tx)
	})
}

func lockInstallationTrust(ctx context.Context, tx pgx.Tx, installation work.ID) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('codename.trust:' || $1::uuid::text, 0))`,
		postgresID(installation))
	return databaseError("could not lock installation trust", err)
}

type recoveryTx struct {
	recovery.Effects
	tx      pgx.Tx
	current recovery.State
}

func (tx *recoveryTx) ReapplyDenial(ctx context.Context, entry recovery.Checkpoint, subject recovery.SubjectKey) error {
	replaying := tx.current.Stage == recovery.AwaitingCheckpoint || tx.current.Stage == recovery.CheckpointUnavailable
	if !replaying || entry.Installation != tx.current.Installation {
		return recovery.ErrRestore
	}
	statement, args := recoveryRevocation(entry, subject)
	if statement == "" {
		return tx.Effects.ReapplyDenial(ctx, entry, subject)
	}
	if subject.Organization != (work.ID{}) {
		if err := sqlgen.New(tx.tx).BindIdentityOrganization(ctx, postgresID(subject.Organization)); err != nil {
			return databaseError("could not bind revocation organization", err)
		}
	}
	change, err := tx.tx.Exec(ctx, statement, args...)
	if err != nil {
		return databaseError("could not reapply revocation", err)
	}
	if change.RowsAffected() == 0 {
		return writeCheckpointAudit(ctx, tx.tx, entry.Installation, "checkpoint-revocation-subject-missing",
			map[string]any{"sequence": entry.Sequence, "subject": entry.Subject})
	}
	return nil
}

func recoveryRevocation(entry recovery.Checkpoint, subject recovery.SubjectKey) (string, []any) {
	switch subject.Kind {
	case recovery.SubjectAccount:
		return `UPDATE users SET disabled_at=COALESCE(disabled_at,$3) WHERE installation_id=$1 AND id=$2`,
			[]any{postgresID(entry.Installation), postgresID(subject.User), entry.At}
	case recovery.SubjectMembership:
		return `UPDATE memberships SET revoked_at=COALESCE(revoked_at,$3) WHERE org_id=$1 AND user_id=$2`,
			[]any{postgresID(subject.Organization), postgresID(subject.User), entry.At}
	case recovery.SubjectProjectGrant:
		return `UPDATE project_grants SET revoked_at=COALESCE(revoked_at,$4) WHERE org_id=$1 AND project_id=$2 AND user_id=$3`,
			[]any{postgresID(subject.Organization), postgresID(subject.Project), postgresID(subject.User), entry.At}
	case recovery.SubjectSession:
		return `UPDATE human_sessions SET revoked_at=COALESCE(revoked_at,$4) WHERE id=$1 AND user_id=$2 AND EXISTS (
			SELECT FROM users u WHERE u.id=$2 AND u.installation_id=$3)`,
			[]any{postgresID(subject.ID), postgresID(subject.User), postgresID(entry.Installation), entry.At}
	case recovery.SubjectToken:
		return `UPDATE api_tokens SET revoked_at=COALESCE(revoked_at,$3) WHERE org_id=$1 AND id=$2`,
			[]any{postgresID(subject.Organization), postgresID(subject.ID), entry.At}
	case recovery.SubjectNode:
		return `UPDATE agents SET revoked_at=COALESCE(revoked_at,$3) WHERE org_id=$1 AND id=$2`,
			[]any{postgresID(subject.Organization), postgresID(subject.Agent), entry.At}
	case recovery.SubjectCertificate:
		serial, _ := hex.DecodeString(subject.Serial) // Verified in the canonical subject parser.
		return `UPDATE agent_certificates SET revoked_at=COALESCE(revoked_at,$4) WHERE org_id=$1 AND agent_id=$2 AND serial=$3`,
			[]any{postgresID(subject.Organization), postgresID(subject.Agent), serial, entry.At}
	case recovery.SubjectProvider:
		return markRevokedProviderSQL, []any{postgresID(entry.Installation), postgresID(subject.Organization), postgresID(subject.ID)}
	case recovery.SubjectInstallation:
		return "", nil
	default:
		return "", nil
	}
}

const markRevokedProviderSQL = `
WITH marked AS (
	INSERT INTO recovery_targets (installation_id,target_kind,org_id,target_id)
	SELECT $1,'provider',org_id,id FROM provider_accounts WHERE org_id=$2 AND id=$3 AND active
	ON CONFLICT (installation_id,target_kind,org_id,target_id) DO NOTHING
)
UPDATE provider_accounts SET active=false WHERE org_id=$2 AND id=$3`

func loadRecoveryState(ctx context.Context, tx pgx.Tx, installation work.ID) (recovery.State, error) {
	state := recovery.State{Installation: installation}
	var sequence *uint64
	var generation *work.Generation
	var digest []byte
	var installedGeneration work.Generation
	err := tx.QueryRow(ctx, `SELECT r.cause, r.stage, r.trust_generation, r.floor_generation,
			r.checkpoint_sequence, r.checkpoint_generation, r.checkpoint_digest, r.emergency, i.trust_generation
		FROM recovery_states r JOIN installations i ON i.id = r.installation_id WHERE r.installation_id = $1
		AND (r.stage = 'unlocked' OR i.restore_locked OR i.issuance_lock_reason = 'cp-history-regressed')`,
		postgresID(installation)).Scan(&state.Cause, &state.Stage, &state.Generation, &state.Floor,
		&sequence, &generation, &digest, &state.Emergency, &installedGeneration)
	if errors.Is(err, pgx.ErrNoRows) {
		return recovery.State{}, recovery.ErrRestore
	}
	if err != nil {
		return recovery.State{}, databaseError("could not read recovery state", err)
	}
	if sequence != nil {
		if generation == nil || len(digest) != len(work.Digest{}) {
			return recovery.State{}, recovery.ErrRestore
		}
		state.Checkpoint = recovery.Head{Sequence: *sequence, Generation: *generation}
		copy(state.Checkpoint.Digest[:], digest)
	}
	if installedGeneration != state.Generation || state.Validate() != nil {
		return recovery.State{}, recovery.ErrRestore
	}
	return state, nil
}

func (tx *recoveryTx) SaveRecoveryState(ctx context.Context, state recovery.State) error {
	if state.Validate() != nil || state.Installation != tx.current.Installation || state.Cause != tx.current.Cause ||
		state.Generation < tx.current.Generation || state.Floor < tx.current.Floor {
		return recovery.ErrRestore
	}
	replayed := state.Stage == recovery.AwaitingFence &&
		(tx.current.Stage == recovery.AwaitingCheckpoint || tx.current.Stage == recovery.CheckpointUnavailable)
	if replayed {
		if err := tx.collectRecoveryTargets(ctx); err != nil {
			return err
		}
		if err := auditRecoveryAdvance(ctx, tx.tx, tx.current, state); err != nil {
			return err
		}
	}
	args := append(recoveryArgs(state), string(tx.current.Stage))
	saved, err := tx.tx.Exec(ctx, `UPDATE recovery_states r
		SET cause=$2, stage=$3, trust_generation=$4, floor_generation=$5, checkpoint_sequence=$6, checkpoint_generation=$7,
			checkpoint_digest=$8, emergency=$9, updated_at=clock_timestamp()
		FROM installations i
		WHERE r.installation_id=$1 AND r.stage=$10 AND i.id=r.installation_id AND i.trust_generation=$4`, args...)
	if err != nil {
		return databaseError("could not save recovery state", err)
	}
	if saved.RowsAffected() != 1 {
		return recovery.ErrRestore
	}
	if state.Stage == recovery.Unlocked {
		cleared, err := tx.tx.Exec(ctx, `UPDATE installations SET restore_locked=false, issuance_locked=false, issuance_lock_reason=NULL
			WHERE id=$1 AND (restore_locked OR issuance_lock_reason='cp-history-regressed')`, postgresID(state.Installation))
		if err != nil {
			return databaseError("could not clear recovery locks", err)
		}
		if cleared.RowsAffected() != 1 {
			return recovery.ErrRestore
		}
	}
	tx.current = state
	return nil
}

func recoveryArgs(state recovery.State) []any {
	args := []any{postgresID(state.Installation), string(state.Cause), string(state.Stage),
		state.Generation, state.Floor, nil, nil, nil, state.Emergency}
	if state.Checkpoint.Sequence != 0 {
		args[5], args[6], args[7] = state.Checkpoint.Sequence, state.Checkpoint.Generation, state.Checkpoint.Digest[:]
	}
	return args
}

func (store *Store) HoldHistoryRegression(ctx context.Context, evidence recovery.Regression, change model.PhaseChange) error {
	if store.role != Signer || !evidence.Valid() ||
		change != (model.PhaseChange{Phase: model.OperationHeld, Reason: model.ReasonCPHistoryRegressed}) {
		return recovery.ErrHistory
	}
	return store.inTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		q := sqlgen.New(tx)
		installation := postgresID(evidence.Installation)
		if err := q.BindInstallation(ctx, installation); err != nil {
			return databaseError("could not bind signer installation", err)
		}
		if err := lockInstallationTrust(ctx, tx, evidence.Installation); err != nil {
			return err
		}
		locked, err := tx.Exec(ctx, `UPDATE installations SET issuance_locked=true, issuance_lock_reason='cp-history-regressed'
			WHERE id=$1`, installation)
		if err != nil {
			return databaseError("could not hold regressed installation", err)
		}
		if locked.RowsAffected() != 1 {
			return recovery.ErrHistory
		}
		return auditHistoryRegression(ctx, q, evidence)
	})
}

func auditHistoryRegression(ctx context.Context, q *sqlgen.Queries, evidence recovery.Regression) error {
	request, err := (id.Random{}).New()
	if err != nil {
		return err
	}
	fields, err := json.Marshal(map[string]string{"source": string(evidence.Source), "evidenceDigest": evidence.EvidenceDigest.String()})
	if err != nil {
		return err
	}
	return databaseError("could not audit history regression", q.WriteInstallationAudit(ctx, sqlgen.WriteInstallationAuditParams{
		InstallationID: postgresID(evidence.Installation), RequestID: postgresID(request), Action: "hold-history-regression",
		Decision: "allowed", SafeFields: fields,
	}))
}
