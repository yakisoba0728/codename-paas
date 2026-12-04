//go:build integration && linux

package backup_test

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/backup"
	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/domain/recovery"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/jackc/pgx/v5"
)

func TestCheckpointHandoverLiveMinIO(t *testing.T) {
	ctx, dsn := testkit.Postgres(t)
	left := handoverBucket(t, "old-checkpoint")
	right := handoverBucket(t, "new-checkpoint")
	admin, err := pgx.Connect(ctx, dsn)
	must(t, err)
	t.Cleanup(func() { _ = admin.Close(ctx) })
	installBackupSchema(t, ctx, admin)
	for _, name := range []string{"checkpoint_replication_permissions", "checkpoint_credential_generation", "checkpoint_destination_moved"} {
		applyRecoveryMigration(t, ctx, admin, name)
	}
	store := openTargetRole(t, ctx, admin, dsn, postgres.Recovery)
	worker := openTargetRole(t, ctx, admin, dsn, postgres.Worker)
	key, sign := newSigningKey(t)
	at := time.Now().UTC().Truncate(time.Microsecond)
	first, err := recovery.SignCheckpoint(recovery.Head{}, installation, 2, recovery.TrustAdvanced,
		recovery.SubjectRef("installation/"+installation.String()), at, sign)
	must(t, err)
	seedCheckpointHandover(t, ctx, admin, first, key)
	old := recovery.CheckpointLocation{Organization: targetRef(t, "provider/00000000-0000-4000-8000-000000000043").Organization,
		Endpoint: "https://s3.example.test", Bucket: "old-checkpoint", CredentialGeneration: 1, VerifiedAt: at}
	must(t, store.SaveCheckpointLocation(ctx, installation, old, 0, "0000000000000001"))
	oldID := recovery.DestinationID(old.Endpoint, old.Bucket)
	newLocation := old
	newLocation.Bucket, newLocation.CredentialGeneration = "new-checkpoint", 2
	newID := recovery.DestinationID(newLocation.Endpoint, newLocation.Bucket)
	assertCheckpointDestinationSubject(t, ctx, admin, newID)
	lookup := func(target work.Digest) (recovery.HandoverReplica, error) {
		switch target {
		case oldID:
			return left, nil
		case newID:
			return right, nil
		default:
			return nil, recovery.ErrCheckpoint
		}
	}
	testDestination := func(want work.Digest, head recovery.Head) {
		t.Helper()
		trail, err := recovery.FollowHandovers(ctx, lookup, oldID, work.Digest{}, installation, first.Head, key, nil)
		must(t, err)
		if trail.Final != want || trail.Head != head || len(trail.Entries) != int(head.Sequence-first.Sequence) {
			t.Fatalf("wrong destination or head: %+v", trail)
		}
	}
	replicateHandoverFixture(t, ctx, recovery.Head{}, first, key, left, right)
	must(t, store.WithCheckpointDestination(ctx, installation, func(locked context.Context) error {
		requireError(t, store.WithCheckpointDestination(ctx, installation, func(context.Context) error {
			t.Error("a second set entered while the installation was locked")
			return nil
		}), recovery.ErrCheckpoint)
		acquired, err := store.WithCheckpointReplication(locked, installation, func(locked context.Context) error {
			canReplicate, err := worker.WithCheckpointReplication(ctx, installation, func(context.Context) error {
				t.Error("worker replicated while the transfer held the lock")
				return nil
			})
			must(t, err)
			if canReplicate {
				t.Fatal("worker did not skip the transfer")
			}
			revocation, err := recovery.SignCheckpoint(first.Head, installation, 2, recovery.SessionRevoked,
				recovery.SubjectRef("user/"+work.ID{4}.String()+"/session/"+work.ID{5}.String()), at, sign)
			must(t, err)
			appendFixtureCheckpoint(t, locked, admin, revocation)
			replicateHandoverFixture(t, locked, first.Head, revocation, key, left, right)
			base, generation, err := store.CheckpointMoveBase(locked, installation, key)
			must(t, err)
			intent, err := recovery.SignHandover(recovery.Handover{Installation: installation, Attempt: work.ID{19},
				Source: oldID, Destination: newID, CredentialGeneration: 2, Sequence: base.Sequence, HeadDigest: base.Digest}, sign)
			must(t, err)
			intentData, err := json.Marshal(intent)
			must(t, err)
			must(t, left.Put(locked, "handover/"+intent.Name(), intentData))
			testDestination(oldID, base)
			subject, err := (recovery.SubjectKey{Kind: recovery.SubjectDestination, ID: installation, Destination: newID}).Ref()
			must(t, err)
			entry, err := recovery.SignCheckpoint(base, installation, generation, recovery.DestinationMoved, subject, at, sign)
			must(t, err)
			must(t, store.CommitCheckpointMove(locked, installation, newLocation, 1, base, entry, key, "0000000000000002", false))
			requireError(t, store.CommitCheckpointMove(locked, installation, newLocation, 1, base, entry, key, "0000000000000002", false),
				postgres.ErrCheckpointMovedHead)
			assertStaleCheckpointCredentialMove(t, locked, store, old, entry, key, sign)
			testDestination(oldID, base)
			repairCheckpointTransferFromBackup(t, locked, store, lookup, newID, entry.Head, key)
			testDestination(newID, entry.Head)
			return nil
		})
		if !acquired {
			t.Fatal("set could not acquire the replication lock")
		}
		return err
	}))
	location, err := store.ReadCheckpointLocation(ctx, installation)
	must(t, err)
	if location.Bucket != newLocation.Bucket || location.CredentialGeneration != 2 {
		t.Fatal("destination generation did not commit")
	}
	requireError(t, store.SaveCheckpointLocation(ctx, installation, newLocation, 1, "0000000000000003"), recovery.ErrCheckpoint)
	assertCheckpointTransferBackupFailure(t, ctx, admin, store, worker)
	checkBackupAfterCheckpointTransfer(t, ctx, admin, dsn, store, location)
}

func replicateHandoverFixture(t *testing.T, ctx context.Context, base recovery.Head, entry recovery.Checkpoint, key ed25519.PublicKey,
	destinations ...*backup.S3,
) {
	t.Helper()
	for _, destination := range destinations {
		head, err := recovery.Replicate(ctx, destination, installation, base, entry.Head, []recovery.Checkpoint{entry}, key)
		must(t, err)
		if head != entry.Head {
			t.Fatalf("transfer did not copy checkpoint %d: %+v", entry.Sequence, head)
		}
	}
}

func repairCheckpointTransferFromBackup(t *testing.T, ctx context.Context, store *postgres.Store,
	lookup recovery.HandoverLookup, destination work.Digest, head recovery.Head, key ed25519.PublicKey,
) {
	t.Helper()
	readBackup := func(ctx context.Context, after uint64) (recovery.CheckpointBatch, error) {
		return store.ReadCheckpointBatch(ctx, installation, after)
	}
	trail, err := recovery.FollowHandovers(ctx, lookup, destination, work.Digest{}, installation, head, key, readBackup)
	must(t, err)
	if trail.Final != destination || trail.Head != head || len(trail.Entries) != 0 {
		t.Fatalf("recovery from the backup taken before publication: %+v", trail)
	}
}

func assertStaleCheckpointCredentialMove(t *testing.T, ctx context.Context, store *postgres.Store, old recovery.CheckpointLocation,
	committed recovery.Checkpoint, key ed25519.PublicKey, sign func([]byte) ([]byte, error),
) {
	t.Helper()
	old.CredentialGeneration++
	target := recovery.DestinationID(old.Endpoint, old.Bucket)
	subject, err := (recovery.SubjectKey{Kind: recovery.SubjectDestination, ID: installation, Destination: target}).Ref()
	must(t, err)
	stale, err := recovery.SignCheckpoint(committed.Head, installation, committed.Generation, recovery.DestinationMoved, subject, committed.At, sign)
	must(t, err)
	requireError(t, store.CommitCheckpointMove(ctx, installation, old, 1, committed.Head, stale, key, "0000000000000003", false),
		recovery.ErrCheckpoint)
	head, err := store.ReadCheckpointHead(ctx, installation)
	must(t, err)
	if head != committed.Head {
		t.Fatalf("stale credential rotation appended a checkpoint: got %+v, want %+v", head, committed.Head)
	}
}

func assertCheckpointDestinationSubject(t *testing.T, ctx context.Context, admin *pgx.Conn, destination work.Digest) {
	t.Helper()
	const check = `SELECT codename.recovery_checkpoint_subject_valid('destination-moved', $1, $2)`
	prefix := "installation/" + installation.String() + "/destination/"
	var allowed, rejected bool
	must(t, admin.QueryRow(ctx, check, prefix+destination.String(), installation).Scan(&allowed))
	must(t, admin.QueryRow(ctx, check, prefix+(work.Digest{}).String(), installation).Scan(&rejected))
	if !allowed || rejected {
		t.Fatalf("destination subject validation: real=%t zero=%t", allowed, rejected)
	}
}

func assertCheckpointTransferBackupFailure(t *testing.T, ctx context.Context, admin *pgx.Conn, local, worker *postgres.Store) {
	t.Helper()
	requireError(t, worker.AuditCheckpointTransferBackup(ctx, installation, work.Digest{}, work.Digest{}), recovery.ErrCheckpoint)
	must(t, local.AuditCheckpointTransferBackup(ctx, installation, work.Digest{}, work.Digest{}))
	var failed, published int
	must(t, admin.QueryRow(ctx, `SELECT
		count(*) FILTER (WHERE action='checkpoint-forced-backup-failed' AND safe_fields='{}'::jsonb),
		count(*) FILTER (WHERE action='checkpoint-forced-backup')
		FROM codename.installation_audit WHERE installation_id=$1`, installation).Scan(&failed, &published))
	if failed != 1 || published != 0 {
		t.Fatalf("forced checkpoint transfer backup audit: failures=%d successes=%d", failed, published)
	}
}

func checkBackupAfterCheckpointTransfer(t *testing.T, ctx context.Context, admin *pgx.Conn, dsn string,
	store *postgres.Store, expected recovery.CheckpointLocation,
) {
	t.Helper()
	dir := privateDir(t)
	dump := postgresTool(t, dir, testkit.BackupLogin(t, ctx, admin, dsn))
	archive, err := backup.NewArchive(memoryObjects{}, dir, 16*backup.ObjectSize)
	must(t, err)
	recipient, identity, err := backup.GenerateRecoveryKey()
	must(t, err)
	defer identity.Destroy()
	public, sign := newSigningKey(t)
	manifest, err := archive.Create(ctx, dump, installation, time.Now(), recipient, sign)
	must(t, err)
	must(t, store.AuditCheckpointTransferBackup(ctx, installation, manifest.Digest, manifest.EncryptedDigest))
	_, err = admin.Exec(ctx, `CREATE DATABASE transfer_backup TEMPLATE template0`)
	must(t, err)
	target, err := url.Parse(dsn)
	must(t, err)
	target.Path = "/transfer_backup"
	rehearsal, err := pgx.Connect(ctx, target.String())
	must(t, err)
	defer func() { _ = rehearsal.Close(ctx) }()
	_, err = rehearsal.Exec(ctx, testkit.PostgresRoleSQL(t, "../../../db", "transfer_backup", false))
	must(t, err)
	must(t, archive.Restore(ctx, manifest, installation, public, identity, postgresTool(t, dir, target.String())))
	var endpoint, bucket string
	var generation uint64
	must(t, rehearsal.QueryRow(ctx, `SELECT endpoint,bucket,credential_generation FROM codename.recovery_checkpoint_destinations`).
		Scan(&endpoint, &bucket, &generation))
	if endpoint != expected.Endpoint || bucket != expected.Bucket || generation != expected.CredentialGeneration {
		t.Fatal("immediate backup did not contain the committed checkpoint destination")
	}
	t.Log("immediate backup replay retained the transferred checkpoint destination")
}

func handoverBucket(t *testing.T, bucket string) *backup.S3 {
	t.Helper()
	_, endpoint, access, secret := testkit.S3(t, bucket)
	key := secretvalue.New([]byte(secret))
	t.Cleanup(key.Destroy)
	transport := &http.Transport{}
	t.Cleanup(transport.CloseIdleConnections)
	out := s3LiveEgress{t: t, client: &http.Client{Transport: transport}, fixtureURL: endpoint,
		wantHost: "s3.example.test", wantDial: "s3.example.test:443"}
	remote, err := backup.NewS3(out, backup.S3Config{Endpoint: "https://s3.example.test", Region: "us-east-1",
		Bucket: bucket, Prefix: "handover-test", AccessKeyID: access, SecretKey: key})
	must(t, err)
	return remote
}

func seedCheckpointHandover(t *testing.T, ctx context.Context, admin *pgx.Conn, entry recovery.Checkpoint, key []byte) {
	t.Helper()
	_, err := admin.Exec(ctx, `INSERT INTO codename.trust_keys(installation_id,key_id,purpose,trust_generation,public_key,not_before,expires_at)
		VALUES($1,'handover-recovery','recovery',2,$2,now()-interval '1 hour',now()+interval '1 day')`, installation, key)
	must(t, err)
	appendFixtureCheckpoint(t, ctx, admin, entry)
}

func appendFixtureCheckpoint(t *testing.T, ctx context.Context, admin *pgx.Conn, entry recovery.Checkpoint) {
	t.Helper()
	_, err := admin.Exec(ctx, `INSERT INTO codename.recovery_checkpoint_entries
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,'handover-recovery',$9)`, installation, entry.Sequence, entry.Generation,
		entry.Kind, entry.Subject, entry.At, entry.Previous[:], entry.Digest[:], entry.Signature)
	must(t, err)
}

func TestDelegatedCheckpointSuffixLiveMinIO(t *testing.T) {
	const bucket = "delegated-checkpoint"
	ctx := t.Context()
	remote := handoverBucket(t, bucket)
	root, signRoot := newSigningKey(t)
	firstPublic, signFirst := newSigningKey(t)
	secondPublic, signSecond := newSigningKey(t)
	initial, err := recovery.SignCheckpointDelegation(recovery.Head{}, installation, 2, firstPublic, now, signRoot)
	must(t, err)
	subject, err := (recovery.SubjectKey{Kind: recovery.SubjectNode, Organization: work.ID{20}, Agent: work.ID{21}}).Ref()
	must(t, err)
	denial, err := recovery.SignCheckpoint(initial.Head, installation, 2, recovery.CertificateRevoked, subject, now, signFirst)
	must(t, err)
	rotated, err := recovery.SignCheckpointDelegation(denial.Head, installation, 2, secondPublic, now, signRoot)
	must(t, err)
	subject, err = (recovery.SubjectKey{Kind: recovery.SubjectAccount, User: work.ID{22}}).Ref()
	must(t, err)
	last, err := recovery.SignCheckpoint(rotated.Head, installation, 2, recovery.AccountDeleted, subject, now, signSecond)
	must(t, err)
	verifier, err := recovery.NewCheckpointVerifier(installation, recovery.Head{}, root)
	must(t, err)
	_, err = verifier.Replicate(ctx, remote, denial.Head, []recovery.Checkpoint{initial, denial})
	must(t, err)
	_, err = verifier.Replicate(ctx, remote, last.Head, []recovery.Checkpoint{rotated, last})
	must(t, err)
	bad, err := recovery.SignCheckpoint(last.Head, installation, 2, recovery.AccountDeleted, subject, now, signFirst)
	must(t, err)
	_, err = verifier.Replicate(ctx, remote, bad.Head, []recovery.Checkpoint{bad})
	requireError(t, err, recovery.ErrCheckpoint)

	destination := recovery.DestinationID("https://s3.example.test", bucket)
	tail, err := recovery.FollowHandovers(ctx, func(id work.Digest) (recovery.HandoverReplica, error) {
		if id != destination {
			return nil, recovery.ErrCheckpoint
		}
		return remote, nil
	}, destination, work.Digest{}, installation, denial.Head, root, func(_ context.Context, after uint64) (recovery.CheckpointBatch, error) {
		if after != 0 {
			return recovery.CheckpointBatch{}, recovery.ErrCheckpoint
		}
		return recovery.CheckpointBatch{Key: root, Entries: []recovery.Checkpoint{initial, denial}}, nil
	})
	must(t, err)
	if tail.Head != last.Head || len(tail.Entries) != 2 || tail.Entries[0].PublicKey != rotated.PublicKey {
		t.Fatal("MinIO suffix did not authenticate the remote-only delegation and its denial")
	}
}
