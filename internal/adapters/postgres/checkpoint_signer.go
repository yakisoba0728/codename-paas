package postgres

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/codename-dev/codename/internal/domain/recovery"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/jackc/pgx/v5"
)

type CheckpointKeyRef struct {
	Installation work.ID
	Generation   work.Generation
	Public       ed25519.PublicKey
}

func (ref CheckpointKeyRef) ID() string { return work.Digest(sha256.Sum256(ref.Public)).String() }

type CheckpointKeyFiles interface {
	Check(CheckpointKeyRef) error
	QuarantineUncommitted(map[string]bool) error
	Stage(work.ID, work.Generation, *CheckpointKeyRef) (ed25519.PublicKey, error)
}

func insertCheckpointTrustKey(ctx context.Context, tx pgx.Tx, installation work.ID, generation work.Generation,
	purpose string, public ed25519.PublicKey, at time.Time,
) error {
	ref := CheckpointKeyRef{Installation: installation, Generation: generation, Public: public}
	result, err := tx.Exec(ctx, `INSERT INTO trust_keys(installation_id,key_id,purpose,trust_generation,public_key,not_before,expires_at)
		SELECT $1,$2,$3,$4,$5,$6,'9999-12-31T00:00:00Z'
		WHERE NOT EXISTS (SELECT FROM trust_keys WHERE installation_id=$1 AND public_key=$5::bytea)`,
		postgresID(installation), ref.ID(), purpose, generation, []byte(public), at)
	if err != nil {
		return databaseError("could not register checkpoint trust key", err)
	}
	if result.RowsAffected() != 1 {
		return recovery.ErrCheckpoint
	}
	return nil
}

func (store *Store) DelegateCheckpointKey(ctx context.Context, installation work.ID, root ed25519.PrivateKey,
	rotate bool, files CheckpointKeyFiles,
) error {
	if store.role != Recovery || len(root) != ed25519.PrivateKeySize || files == nil {
		return recovery.ErrCheckpoint
	}
	return store.checkpointTx(ctx, installation, pgx.ReadWrite, func(tx pgx.Tx) error {
		return initializeCheckpointKey(ctx, tx, installation, root, rotate, files)
	})
}

func initializeCheckpointKey(ctx context.Context, tx pgx.Tx, installation work.ID, root ed25519.PrivateKey,
	rotate bool, files CheckpointKeyFiles,
) error {
	generation, held, err := checkpointAuthority(ctx, tx, installation)
	if err != nil || held {
		return errors.Join(recovery.ErrCheckpoint, err)
	}
	head, err := loadCheckpointHead(ctx, tx, installation)
	if err != nil {
		return err
	}
	public := root.Public().(ed25519.PublicKey)
	now := time.Now().UTC().Truncate(time.Microsecond)
	if err := prepareCheckpointRoot(ctx, tx, installation, generation, head, public, now, rotate); err != nil {
		return err
	}
	verifier, err := verifyStoredCheckpoints(ctx, tx, installation, head, public)
	if err != nil {
		return err
	}
	if err := quarantineCheckpointKeys(ctx, tx, installation, files); err != nil {
		return err
	}
	active := verifier.OnlineKey()
	var previous *CheckpointKeyRef
	if len(active) != 0 {
		previous = &CheckpointKeyRef{installation, generation, active}
	}
	if !rotate && previous != nil {
		return files.Check(*previous)
	}
	if rotate && previous == nil {
		return recovery.ErrCheckpoint
	}
	if !rotate {
		if err := backfillCheckpointRevocations(ctx, tx, installation); err != nil {
			return err
		}
	}
	return delegateCheckpoint(ctx, tx, &verifier, installation, generation, now,
		func(raw []byte) ([]byte, error) { return ed25519.Sign(root, raw), nil }, files, previous)
}

func quarantineCheckpointKeys(ctx context.Context, tx pgx.Tx, installation work.ID, files CheckpointKeyFiles) error {
	rows, err := tx.Query(ctx, `SELECT key_id FROM trust_keys WHERE installation_id=$1 AND purpose='checkpoint-signing'`,
		postgresID(installation))
	if err != nil {
		return databaseError("could not list committed checkpoint keys", err)
	}
	keys, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return databaseError("could not read committed checkpoint keys", err)
	}
	committed := make(map[string]bool, len(keys))
	for _, id := range keys {
		committed[id] = true
	}
	return files.QuarantineUncommitted(committed)
}

func prepareCheckpointRoot(ctx context.Context, tx pgx.Tx, installation work.ID, generation work.Generation,
	head recovery.Head, public ed25519.PublicKey, now time.Time, rotate bool,
) error {
	stored, err := checkpointRecoveryKey(ctx, tx, installation)
	if err != nil {
		return err
	}
	if len(stored) == 0 && head.Sequence == 0 && !rotate {
		return insertCheckpointTrustKey(ctx, tx, installation, generation, "recovery", public, now)
	}
	if !public.Equal(stored) {
		return recovery.ErrCheckpoint
	}
	_, err = trustedRecoveryKey(ctx, tx, installation, public, now)
	return err
}

func checkpointAuthority(ctx context.Context, tx pgx.Tx, installation work.ID) (work.Generation, bool, error) {
	if err := lockInstallationTrust(ctx, tx, installation); err != nil {
		return 0, true, err
	}
	if err := lockCheckpointAppend(ctx, tx, installation); err != nil {
		return 0, true, err
	}
	var generation work.Generation
	var held bool
	err := tx.QueryRow(ctx, `SELECT trust_generation,restore_locked OR issuance_lock_reason IS NOT NULL
		FROM installations WHERE id=$1`, postgresID(installation)).Scan(&generation, &held)
	return generation, held, databaseError("could not read checkpoint signing authority", err)
}

func delegateCheckpoint(ctx context.Context, tx pgx.Tx, verifier *recovery.CheckpointVerifier, installation work.ID,
	generation work.Generation, at time.Time, sign func([]byte) ([]byte, error), files CheckpointKeyFiles, previous *CheckpointKeyRef,
) error {
	public, err := files.Stage(installation, generation, previous)
	if err != nil {
		return err
	}
	entry, err := recovery.SignCheckpointDelegation(verifier.Head(), installation, generation, public, at, sign)
	if err != nil {
		return err
	}
	return appendVerifiedCheckpoint(ctx, tx, verifier, entry)
}

type CheckpointKeyReader func(CheckpointKeyRef) (ed25519.PrivateKey, error)

func (store *Store) RecordCheckpointRevocations(ctx context.Context, installation work.ID, load CheckpointKeyReader) (int, error) {
	if store.role != Signer || load == nil {
		return 0, recovery.ErrCheckpoint
	}
	var count int
	err := store.checkpointTx(ctx, installation, pgx.ReadWrite, func(tx pgx.Tx) error {
		generation, held, err := checkpointAuthority(ctx, tx, installation)
		if err != nil || held {
			return err
		}
		batch, err := checkpointRevocations(ctx, tx, installation)
		if err != nil || len(batch) == 0 {
			return err
		}
		if err := recordCheckpointBatch(ctx, tx, installation, generation, batch, load); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO checkpoint_signer_progress(installation_id,sequence) VALUES ($1,$2)
			ON CONFLICT (installation_id) DO UPDATE SET sequence=excluded.sequence`,
			postgresID(installation), batch[len(batch)-1].sequence)
		count = len(batch)
		return databaseError("could not save checkpoint signer progress", err)
	})
	if err != nil {
		return 0, err
	}
	return count, nil
}

func recordCheckpointBatch(ctx context.Context, tx pgx.Tx, installation work.ID, generation work.Generation,
	batch []checkpointRevocationSource, load CheckpointKeyReader,
) error {
	head, err := loadCheckpointHead(ctx, tx, installation)
	if err != nil || head.Generation != generation {
		return errors.Join(recovery.ErrCheckpoint, err)
	}
	public, err := checkpointRecoveryKey(ctx, tx, installation)
	if err != nil {
		return err
	}
	verifier, err := verifyStoredCheckpoints(ctx, tx, installation, head, public)
	if err != nil || len(verifier.OnlineKey()) != ed25519.PublicKeySize {
		return errors.Join(recovery.ErrCheckpoint, err)
	}
	ref := CheckpointKeyRef{installation, generation, verifier.OnlineKey()}
	key, err := load(ref)
	defer clear(key)
	if err != nil || len(key) != ed25519.PrivateKeySize || !ref.Public.Equal(key.Public()) {
		return recovery.ErrCheckpoint
	}
	for _, source := range batch {
		if err := recordCheckpointSource(ctx, tx, &verifier, ref, key, source); err != nil {
			return err
		}
	}
	return nil
}

func recordCheckpointSource(ctx context.Context, tx pgx.Tx, verifier *recovery.CheckpointVerifier, ref CheckpointKeyRef,
	key ed25519.PrivateKey, source checkpointRevocationSource,
) error {
	var recorded bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM recovery_checkpoint_entries
		WHERE (installation_id,event_kind,subject_ref,occurred_at)=($1,$2,$3,$4))`,
		postgresID(ref.Installation), source.kind, source.subject, source.at).Scan(&recorded)
	if err != nil || recorded {
		return databaseError("could not compare existing checkpoint evidence", err)
	}
	if err := verifyCheckpointSource(ctx, tx, ref.Installation, source); err != nil {
		return err
	}
	entry, err := recovery.SignCheckpoint(verifier.Head(), ref.Installation, ref.Generation, source.kind, source.subject, source.at,
		func(raw []byte) ([]byte, error) { return ed25519.Sign(key, raw), nil })
	if err != nil {
		return err
	}
	signer, err := verifier.AcceptSigner(entry)
	if err != nil {
		return err
	}
	return appendCheckpoint(ctx, tx, entry, signer)
}

type checkpointRevocationSource struct {
	sequence uint64
	kind     recovery.EventKind
	subject  recovery.SubjectRef
	at       time.Time
}

const checkpointSourcePageSize = 64

func checkpointRevocations(ctx context.Context, tx pgx.Tx, installation work.ID) ([]checkpointRevocationSource, error) {
	rows, err := tx.Query(ctx, `SELECT s.sequence,s.event_kind,s.subject_ref,s.occurred_at
		FROM checkpoint_revocation_sources s LEFT JOIN checkpoint_signer_progress p USING (installation_id)
		WHERE s.installation_id=$1 AND s.sequence>COALESCE(p.sequence,0) ORDER BY s.sequence LIMIT $2`,
		postgresID(installation), checkpointSourcePageSize)
	if err != nil {
		return nil, databaseError("could not read checkpoint revocation sources", err)
	}
	defer rows.Close()
	var sources []checkpointRevocationSource
	for rows.Next() {
		var source checkpointRevocationSource
		if err := rows.Scan(&source.sequence, &source.kind, &source.subject, &source.at); err != nil {
			return nil, databaseError("could not decode checkpoint revocation source", err)
		}
		sources = append(sources, source)
	}
	return sources, databaseError("could not finish checkpoint revocation sources", rows.Err())
}

func verifyCheckpointSource(ctx context.Context, tx pgx.Tx, installation work.ID, source checkpointRevocationSource) error {
	subject, err := recovery.ParseSubjectRef(string(source.subject))
	if err != nil {
		return err
	}
	q := sqlgen.New(tx)
	if subject.Organization != (work.ID{}) {
		if err := q.BindIdentityOrganization(ctx, postgresID(subject.Organization)); err != nil {
			return databaseError("could not bind checkpoint source organization", err)
		}
		var belongs bool
		err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM organizations WHERE installation_id=$1 AND id=$2)`,
			postgresID(installation), postgresID(subject.Organization)).Scan(&belongs)
		if err != nil || !belongs {
			return errors.Join(recovery.ErrCheckpoint, err)
		}
	}
	if subject.User != (work.ID{}) {
		if err := q.BindIdentitySubject(ctx, postgresID(subject.User)); err != nil {
			return databaseError("could not bind checkpoint source subject", err)
		}
	}
	if source.kind == recovery.ProviderRevoked || source.kind == recovery.AccountDeleted {
		return verifyApprovedCheckpointSource(ctx, tx, installation, source, subject)
	}
	target, args := recoveryRevocation(recovery.Checkpoint{Installation: installation, Kind: source.kind}, subject)
	if target.table == "" || target.column == "" {
		return recovery.ErrCheckpoint
	}
	var stamp *time.Time
	err = tx.QueryRow(ctx, "SELECT "+target.column+" FROM "+target.table+" WHERE "+target.predicate, args...).Scan(&stamp)
	if err != nil || stamp == nil || !stamp.Equal(source.at) {
		return errors.Join(recovery.ErrCheckpoint, err)
	}
	return nil
}

func backfillCheckpointRevocations(ctx context.Context, tx pgx.Tx, installation work.ID) error {
	id := postgresID(installation)
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('codename.checkpoint-ingress:' || $1::uuid::text,0))`, id); err != nil {
		return databaseError("could not lock checkpoint backfill", err)
	}
	_, err := tx.Exec(ctx, `INSERT INTO checkpoint_revocation_sources(installation_id,event_kind,subject_ref,occurred_at)
		SELECT $1,'account-disabled','user/'||id,disabled_at FROM users WHERE installation_id=$1 AND disabled_at IS NOT NULL
		UNION ALL SELECT $1,'session-revoked','user/'||u.id||'/session/'||s.id,s.revoked_at
			FROM users u JOIN human_sessions s ON s.user_id=u.id WHERE u.installation_id=$1 AND s.revoked_at IS NOT NULL
		ON CONFLICT DO NOTHING`, id)
	if err != nil {
		return databaseError("could not backfill installation checkpoint denials", err)
	}
	orgs, err := recoveryOrganizations(ctx, tx, installation)
	if err != nil {
		return err
	}
	for _, org := range orgs {
		scoped := postgresID(org)
		if err := sqlgen.New(tx).BindIdentityOrganization(ctx, scoped); err != nil {
			return databaseError("could not bind checkpoint backfill organization", err)
		}
		_, err := tx.Exec(ctx, `INSERT INTO checkpoint_revocation_sources(installation_id,event_kind,subject_ref,occurred_at)
			SELECT $1::uuid,kind,'org/'||$2::uuid||'/'||subject,at FROM (
				SELECT 'certificate-revoked' AS kind,'node/'||id AS subject,revoked_at AS at FROM agents WHERE org_id=$2
				UNION ALL SELECT 'certificate-revoked','node/'||agent_id||'/cert/'||encode(serial,'hex'),revoked_at FROM agent_certificates WHERE org_id=$2
				UNION ALL SELECT 'token-revoked','token/'||id,revoked_at FROM api_tokens WHERE org_id=$2
				UNION ALL SELECT 'role-removed','member/'||user_id,revoked_at FROM memberships WHERE org_id=$2
				UNION ALL SELECT 'role-removed','project/'||project_id||'/grant/'||user_id,revoked_at FROM project_grants WHERE org_id=$2
			) originals WHERE at IS NOT NULL ORDER BY at,kind,subject ON CONFLICT DO NOTHING`, id, scoped)
		if err != nil {
			return databaseError("could not backfill organization checkpoint denials", err)
		}
	}
	return nil
}
