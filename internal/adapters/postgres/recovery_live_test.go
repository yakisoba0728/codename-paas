package postgres

import (
	"context"
	"crypto/ed25519"
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/domain/recovery"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/jackc/pgx/v5"
)

type recoveryFixtureEffects struct {
	recovery.Effects
	tx pgx.Tx
}

func (f recoveryFixtureEffects) ReapplyDenial(ctx context.Context, entry recovery.Checkpoint, subject recovery.SubjectKey) error {
	if entry.Kind != recovery.ProviderRevoked {
		return recovery.ErrRestore
	}
	_, err := f.tx.Exec(ctx, `INSERT INTO installation_audit
		(installation_id,request_id,action,decision,safe_fields) VALUES ($1,$2,'fixture-reapply','allowed',jsonb_build_object('subject',$3::text))`,
		postgresID(entry.Installation), postgresID(work.ID{5}), entry.Subject)
	return err
}

type recoveryFixtureAuthority struct{ recovery.LocalAuthority }

func (recoveryFixtureAuthority) Authorize(context.Context, work.ID, recovery.Stage) (work.ID, error) {
	return work.ID{1}, nil
}

func recoveryFixture(t *testing.T) (context.Context, *RecoveryStore, *pgx.Conn) {
	t.Helper()
	ctx, conn := openFixture(t, Recovery)
	store, err := NewRecoveryStore(conn, func(tx pgx.Tx) recovery.Effects { return recoveryFixtureEffects{tx: tx} })
	requireOK(t, err)
	admin, err := pgx.Connect(ctx, fixtureDSN(t, "test_admin"))
	requireOK(t, err)
	installation := postgresID(scopeA.Ref().InstallationID)
	var restore, issuance, upgrade bool
	var reason *string
	requireOK(t, admin.QueryRow(ctx, `SELECT restore_locked,issuance_locked,issuance_lock_reason,upgrade_failed_locked
		FROM codename.installations WHERE id=$1`, installation).Scan(&restore, &issuance, &reason, &upgrade))
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_, err := admin.Exec(cleanup, "DELETE FROM codename.recovery_states WHERE installation_id=$1", installation)
		requireOK(t, err)
		_, err = admin.Exec(cleanup, `UPDATE codename.installations
			SET restore_locked=$1,issuance_locked=$2,issuance_lock_reason=$3,upgrade_failed_locked=$4 WHERE id=$5`,
			restore, issuance, reason, upgrade, installation)
		requireOK(t, err)
		_, err = admin.Exec(cleanup, "DELETE FROM codename.installation_audit WHERE action='hold-history-regression'")
		requireOK(t, err)
		_, err = admin.Exec(cleanup, "DELETE FROM codename.installation_audit WHERE action='checkpoint-revocation-subject-missing'")
		requireOK(t, err)
		requireOK(t, admin.Close(cleanup))
	})
	return ctx, store, admin
}

func TestRecoveryStateSurvivesReconnect(t *testing.T) {
	ctx, store, admin := recoveryFixture(t)
	installation := scopeA.Ref().InstallationID
	history := recovery.History{Installation: installation, Generation: 1}
	read := func(context.Context, recovery.Tx, recovery.State) error { return nil }
	wantError(t, store.InRecovery(ctx, installation, read), recovery.ErrRestore)
	wantError(t, store.LockRestored(ctx, recovery.History{}, 1), recovery.ErrRestore)
	wantError(t, store.LockRestored(ctx, recovery.History{Installation: installation, Generation: 2}, 2), recovery.ErrRestore)
	requireOK(t, store.LockRestored(ctx, history, 4))
	wantError(t, store.LockRestored(ctx, history, 4), recovery.ErrRestore)
	wantError(t, store.InRecovery(ctx, work.ID{}, read), recovery.ErrRestore)
	wantError(t, store.InRecovery(ctx, work.ID{7}, read), recovery.ErrRestore)

	key, private, err := ed25519.GenerateKey(nil)
	requireOK(t, err)
	defer clear(private)
	entry, err := recovery.SignCheckpoint(recovery.Head{}, installation, 3, recovery.TrustAdvanced,
		recovery.SubjectRef("installation/"+installation.String()), time.Now(), func(data []byte) ([]byte, error) {
			return ed25519.Sign(private, data), nil
		})
	requireOK(t, err)
	denial, err := recovery.SignCheckpoint(entry.Head, installation, 3, recovery.ProviderRevoked,
		recovery.SubjectRef("org/"+scopeA.Ref().OrganizationID.String()+"/provider/"+work.ID{5}.String()), entry.At, func(data []byte) ([]byte, error) {
			return ed25519.Sign(private, data), nil
		})
	requireOK(t, err)
	service, err := recovery.New(store, recoveryFixtureAuthority{})
	requireOK(t, err)
	suffix := []recovery.Checkpoint{entry, denial}
	wantError(t, service.Replay(ctx, installation, denial.Head, suffix, key), recovery.ErrCheckpoint)
	const keyID = "restore-fixture-recovery"
	_, err = admin.Exec(ctx, `INSERT INTO codename.trust_keys
		(installation_id,key_id,purpose,trust_generation,public_key,not_before,expires_at)
		VALUES ($1,$2,'recovery',1,$3,$4::timestamptz - interval '1 day',$4::timestamptz + interval '1 day')`,
		postgresID(installation), keyID, []byte(key), entry.At)
	requireOK(t, err)
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_, err := admin.Exec(cleanup, `DELETE FROM codename.provider_account_revocations WHERE installation_id=$1
			AND replay_sequence IN (SELECT sequence FROM codename.recovery_checkpoint_entries WHERE installation_id=$1 AND key_id=$2)`,
			postgresID(installation), keyID)
		requireOK(t, err)
		_, err := admin.Exec(cleanup, "DELETE FROM codename.recovery_checkpoint_entries WHERE key_id=$1", keyID)
		requireOK(t, err)
		_, err = admin.Exec(cleanup, "DELETE FROM codename.trust_keys WHERE key_id=$1", keyID)
		requireOK(t, err)
	})
	requireOK(t, service.Replay(ctx, installation, denial.Head, suffix, key))
	var head recovery.Head
	var digest []byte
	requireOK(t, admin.QueryRow(ctx, `SELECT sequence,trust_generation,entry_digest FROM codename.recovery_checkpoint_entries
		WHERE installation_id=$1 ORDER BY sequence DESC LIMIT 1`, postgresID(installation)).Scan(&head.Sequence, &head.Generation, &digest))
	copy(head.Digest[:], digest)
	if head != denial.Head {
		t.Fatal("the restored journal did not reach the verified remote head")
	}
	var subject string
	requireOK(t, admin.QueryRow(ctx, `SELECT safe_fields->>'subject' FROM codename.installation_audit
		WHERE installation_id=$1 AND action='checkpoint-revocation-subject-missing'`, postgresID(installation)).Scan(&subject))
	if subject != string(denial.Subject) {
		t.Fatal("the restored journal lost the denial reapplied after backup")
	}
	checkCheckpointRoleAccess(t, ctx, admin, store, installation, denial.Head)
	store.store.Close()
	_, conn := openFixture(t, Recovery)
	store, err = NewRecoveryStore(conn, func(pgx.Tx) recovery.Effects { return recoveryFixtureEffects{} })
	requireOK(t, err)
	abort := errors.New("abort recovery step after persisting")
	changeStage := func(ctx context.Context, tx recovery.Tx, state recovery.State) error {
		if state.Stage != recovery.AwaitingFence || state.Cause != recovery.Restored ||
			state.Generation != 1 || state.Floor != 4 || state.Checkpoint != denial.Head {
			t.Fatalf("persisted recovery state after reconnect = %+v", state)
		}
		regressed := state
		regressed.Floor--
		wantError(t, tx.SaveRecoveryState(ctx, regressed), recovery.ErrRestore)
		state.Stage = recovery.AwaitingUnlock
		return tx.SaveRecoveryState(ctx, state)
	}
	wantError(t, store.InRecovery(ctx, installation, func(ctx context.Context, tx recovery.Tx, state recovery.State) error {
		requireOK(t, changeStage(ctx, tx, state))
		return abort
	}), abort)
	requireOK(t, store.InRecovery(ctx, installation, changeStage))
	service, err = recovery.New(store, recoveryFixtureAuthority{})
	requireOK(t, err)
	requireOK(t, service.Unlock(ctx, installation))
	var restore, issuance bool
	requireOK(t, admin.QueryRow(ctx, "SELECT restore_locked, issuance_locked FROM codename.installations").Scan(&restore, &issuance))
	if restore || issuance {
		t.Fatal("recovery lock survived the committed unlock")
	}
	t.Log("restore lock, checkpoint state and unlock persisted across a new recovery login")
}

func checkCheckpointRoleAccess(t *testing.T, ctx context.Context, admin *pgx.Conn, store *RecoveryStore, installation work.ID, expected recovery.Head) {
	t.Helper()
	_, api := openFixture(t, API)
	_, worker := openFixture(t, Worker)
	_, signer := openFixture(t, Signer)
	identityKey := secretvalue.New(make([]byte, 32))
	defer identityKey.Destroy()
	identityStore, err := NewIdentityStore(api, installation, identityKey)
	requireOK(t, err)
	access, err := identityStore.Access(ctx)
	requireOK(t, err)
	if access.DREvidenceConfigured {
		t.Fatal("API reported checkpoint evidence before the destination was verified")
	}
	location := recovery.CheckpointLocation{CredentialGeneration: 1, Organization: scopeA.Ref().OrganizationID, Endpoint: "https://checkpoint.example.test",
		Bucket: "checkpoint", VerifiedAt: time.Now().UTC().Truncate(time.Microsecond)}
	wantError(t, worker.SaveCheckpointLocation(ctx, installation, location, 0, "aabbccddeeff0011"), recovery.ErrCheckpoint)
	requireOK(t, store.store.SaveCheckpointLocation(ctx, installation, location, 0, "aabbccddeeff0011"))
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_, err := admin.Exec(cleanup, "DELETE FROM codename.recovery_checkpoint_destinations WHERE installation_id=$1", postgresID(installation))
		requireOK(t, err)
		_, err = admin.Exec(cleanup, "DELETE FROM codename.installation_audit WHERE action LIKE 'checkpoint-%' AND installation_id=$1", postgresID(installation))
		requireOK(t, err)
	})
	access, err = identityStore.Access(ctx)
	requireOK(t, err)
	if !access.DREvidenceConfigured {
		t.Fatal("API did not report the verified checkpoint destination")
	}
	got, err := worker.ReadCheckpointLocation(ctx, installation)
	requireOK(t, err)
	if got != location {
		t.Fatal("worker did not read the verified destination")
	}
	_, err = signer.ReadCheckpointLocation(ctx, installation)
	wantError(t, err, recovery.ErrCheckpoint)
	head, err := worker.ReadCheckpointHead(ctx, installation)
	requireOK(t, err)
	if head != expected {
		t.Fatal("worker did not see the replayed checkpoint head")
	}
	batch, err := worker.ReadCheckpointBatch(ctx, installation, 1)
	requireOK(t, err)
	if len(batch.Entries) != 1 || batch.Entries[0].Head != expected || len(batch.Key) != ed25519.PublicKeySize {
		t.Fatal("worker did not see the complete replayed suffix")
	}
	requireOK(t, worker.AuditCheckpointReplication(ctx, installation, "checkpoint-replication-delayed", expected.Sequence))
	wantError(t, signer.AuditCheckpointReplication(ctx, installation, "checkpoint-replication-delayed", expected.Sequence), recovery.ErrCheckpoint)
}

func TestRecoveryHistoryHoldPersistsAndAudits(t *testing.T) {
	ctx, store, admin := recoveryFixture(t)
	installation := scopeA.Ref().InstallationID
	history := recovery.History{Installation: installation, Generation: 1}
	wantError(t, store.LockRegressed(ctx, history, 4), recovery.ErrRestore)
	_, signer := openFixture(t, Signer)
	evidence := recovery.Regression{Installation: installation, Source: recovery.IndependentCheckpoint, EvidenceDigest: work.Digest{1}}
	requireOK(t, recovery.HoldDetected(ctx, signer, evidence))
	requireOK(t, store.LockRegressed(ctx, history, 4))
	requireOK(t, store.InRecovery(ctx, installation, func(_ context.Context, _ recovery.Tx, state recovery.State) error {
		if state.Cause != recovery.HistoryRegressed || state.Stage != recovery.AwaitingCheckpoint || state.Floor != 4 {
			t.Fatalf("history regression state = %+v", state)
		}
		return nil
	}))
	var reason, source, digest string
	requireOK(t, admin.QueryRow(ctx, `SELECT i.issuance_lock_reason, a.safe_fields->>'source', a.safe_fields->>'evidenceDigest'
		FROM codename.installations i JOIN codename.installation_audit a ON a.installation_id=i.id
		WHERE i.issuance_locked AND a.action='hold-history-regression'`).Scan(&reason, &source, &digest))
	if reason != string(recovery.HistoryRegressed) || source != string(evidence.Source) || digest != evidence.EvidenceDigest.String() {
		t.Fatal("history lock or audit did not retain evidence")
	}
	t.Log("signer held writes and audited the regression in the installation transaction")
}
