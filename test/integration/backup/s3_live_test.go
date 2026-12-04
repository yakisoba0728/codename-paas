//go:build integration

package backup_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/codename-dev/codename/internal/adapters/backup"
	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/cp/worker"
	"github.com/codename-dev/codename/internal/domain/recovery"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/testkit"
)

type s3LiveEgress struct {
	t                    *testing.T
	client               *http.Client
	fixtureURL           string
	wantHost             string
	wantDial             string
	allowMissingKeyFiles bool
}

func (e s3LiveEgress) Do(ctx context.Context, scope ports.ApprovedDestination, input ports.BoundedRequest) (ports.BoundedResponse, error) {
	e.t.Helper()
	canonical, err := scope.ResolveURL(input.URL)
	if err != nil {
		return ports.BoundedResponse{}, err
	}
	if canonical.String() != input.URL || canonical.Host != e.wantHost || scope.Address() != e.wantDial {
		e.t.Fatal("signed URL, normalized authority or dial endpoint differs")
	}
	// Route the fixture over loopback while preserving the signed wire authority.
	req, err := http.NewRequestWithContext(ctx, input.Method, e.fixtureURL+canonical.RequestURI(), bytes.NewReader(input.Body))
	if err != nil {
		return ports.BoundedResponse{}, err
	}
	req.Host = canonical.Host
	req.Header = http.Header(input.Header).Clone()
	res, err := e.client.Do(req)
	if err != nil {
		return ports.BoundedResponse{}, err
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(res.Body, backup.ObjectSize+1))
	missingKeyFiles := e.allowMissingKeyFiles && res.StatusCode == http.StatusNotFound &&
		input.Method == http.MethodGet && strings.Contains(canonical.Path, "/key-files/")
	if res.StatusCode != http.StatusOK && res.StatusCode != http.StatusPreconditionFailed && res.StatusCode != http.StatusNoContent && !missingKeyFiles {
		e.t.Errorf("S3 returned HTTP %d for %s with Host %s", res.StatusCode, input.Method, req.Host)
	}
	return ports.BoundedResponse{Status: res.StatusCode, Body: body}, err
}

func TestS3LiveSigV4Authority(t *testing.T) {
	const bucket = "backup-bucket"
	const region = "us-east-1"
	ctx, fixtureURL, accessKey, secretKey := testkit.S3(t, bucket)
	transport := &http.Transport{}
	t.Cleanup(transport.CloseIdleConnections)
	httpClient := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	secret := secretvalue.New([]byte(secretKey))
	t.Cleanup(secret.Destroy)
	for _, tc := range []struct{ name, endpoint, host, dial string }{
		{"implicit-443", "https://s3.example.test", "s3.example.test", "s3.example.test:443"},
		{"explicit-443", "https://S3.EXAMPLE.TEST.:443", "s3.example.test", "s3.example.test:443"},
		{"nondefault", "https://s3.example.test:9000", "s3.example.test:9000", "s3.example.test:9000"},
		{"ipv6-443", "https://[2606:4700:4700::1111]:443", "[2606:4700:4700::1111]", "[2606:4700:4700::1111]:443"},
		{"ipv6-nondefault", "https://[2606:4700:4700::1111]:9000", "[2606:4700:4700::1111]:9000", "[2606:4700:4700::1111]:9000"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := s3LiveEgress{t: t, client: httpClient, fixtureURL: fixtureURL, wantHost: tc.host, wantDial: tc.dial}
			store, err := backup.NewS3(out, backup.S3Config{
				Endpoint: tc.endpoint, Region: region, Bucket: bucket, Prefix: tc.name,
				AccessKeyID: accessKey, SecretKey: secret,
			})
			must(t, err)
			must(t, store.Verify(ctx))
			t.Logf("SigV4 PUT/GET accepted with Host %s and dial authority %s", tc.host, tc.dial)
		})
	}
}

func TestS3LiveCheckpointConflict(t *testing.T) {
	const bucket = "checkpoint-bucket"
	ctx, endpoint, access, secret := testkit.S3(t, bucket)
	credential := secretvalue.New([]byte(secret))
	t.Cleanup(credential.Destroy)
	client := &http.Client{Transport: &http.Transport{}}
	t.Cleanup(client.CloseIdleConnections)
	out := s3LiveEgress{t: t, client: client, fixtureURL: endpoint, wantHost: "s3.example.test", wantDial: "s3.example.test:443"}
	store, err := backup.NewS3(out, backup.S3Config{
		Endpoint: "https://s3.example.test", Region: "us-east-1", Bucket: bucket, Prefix: "restore", AccessKeyID: access,
		SecretKey: credential,
	})
	must(t, err)
	seeded := []byte("remote-suffix-entry")
	must(t, store.PutCheckpoint(ctx, 9, seeded))
	must(t, store.PutCheckpoint(ctx, 9, seeded))
	if err := store.PutCheckpoint(ctx, 9, []byte("different-local-entry")); !errors.Is(err, backup.ErrObjectConflict) {
		t.Fatalf("forked checkpoint was not refused: %v", err)
	}
	remote, err := store.GetCheckpoint(ctx, 9)
	must(t, err)
	if !bytes.Equal(remote, seeded) {
		t.Fatal("conditional PUT overwrote the previously verified remote checkpoint")
	}
	end, err := store.CheckpointEnd(ctx)
	must(t, err)
	if end != 9 {
		t.Fatalf("MinIO checkpoint end = %d, want 9", end)
	}
	allowed, err := store.VerifyCheckpointAccess(ctx)
	must(t, err)
	if !allowed {
		t.Fatal("MinIO root credential did not report its probe-object delete privilege")
	}
}

func TestCheckpointWorkerLiveMinIO(t *testing.T) {
	const bucket = "checkpoint-bucket"
	ctx, dsn := testkit.Postgres(t)
	admin, err := pgx.Connect(ctx, dsn)
	must(t, err)
	t.Cleanup(func() { _ = admin.Close(context.WithoutCancel(ctx)) })
	installBackupSchema(t, ctx, admin)
	for _, migration := range []string{"checkpoint_replication_permissions", "checkpoint_credential_generation"} {
		applyRecoveryMigration(t, ctx, admin, migration)
	}
	local := openTargetRole(t, ctx, admin, dsn, postgres.Recovery)
	source := openTargetRole(t, ctx, admin, dsn, postgres.Worker)
	remote := handoverBucket(t, bucket)
	at := time.Now().UTC().Truncate(time.Microsecond).Add(-2 * time.Minute)
	key, sign := newSigningKey(t)
	subject := recovery.SubjectRef("installation/" + installation.String())
	entry, err := recovery.SignCheckpoint(recovery.Head{}, installation, 2, recovery.TrustAdvanced, subject, at, sign)
	must(t, err)
	seedCheckpointHandover(t, ctx, admin, entry, key)
	location := recovery.CheckpointLocation{Endpoint: "https://s3.example.test", Bucket: bucket, VerifiedAt: at,
		Organization: targetRef(t, "provider/00000000-0000-4000-8000-000000000043").Organization, CredentialGeneration: 1}
	must(t, local.SaveCheckpointLocation(ctx, installation, location, 0, "0000000000000001"))

	unavailable := errors.New("checkpoint storage unavailable")
	run := worker.CheckpointWorker{Installation: installation, Source: source, Lock: source.WithCheckpointReplication,
		IsConflict: func(err error) bool { return errors.Is(err, backup.ErrObjectConflict) },
		Open: func(recovery.CheckpointLocation) (recovery.CheckpointEndpoint, func(), error) {
			return nil, nil, unavailable
		}}
	requireError(t, run.ReplicateOnce(ctx, at.Add(2*time.Minute)), unavailable)
	run.Open = func(got recovery.CheckpointLocation) (recovery.CheckpointEndpoint, func(), error) {
		if got != location {
			t.Fatalf("worker used an unverified checkpoint location: %+v", got)
		}
		return remote, func() {}, nil
	}
	must(t, run.ReplicateOnce(ctx, at.Add(2*time.Minute)))
	restarted := worker.CheckpointWorker{Installation: installation, Source: source, Lock: run.Lock, Open: run.Open, IsConflict: run.IsConflict}
	must(t, restarted.ReplicateOnce(ctx, at.Add(2*time.Minute)))
	raw, err := remote.GetCheckpoint(ctx, entry.Sequence)
	must(t, err)
	var uploaded recovery.Checkpoint
	must(t, json.Unmarshal(raw, &uploaded))
	must(t, recovery.VerifyChain(installation, recovery.Head{}, entry.Head, []recovery.Checkpoint{uploaded}, key))

	revoked := recovery.SubjectRef("org/" + location.Organization.String() + "/token/00000000-0000-4000-8000-000000000055")
	next, err := recovery.SignCheckpoint(entry.Head, installation, 2, recovery.TokenRevoked, revoked, at.Add(time.Second), sign)
	must(t, err)
	appendFixtureCheckpoint(t, ctx, admin, next)
	assertCheckpointReplicationFork(t, ctx, admin, remote, &restarted, next.Sequence)
}

func assertCheckpointReplicationFork(t *testing.T, ctx context.Context, admin *pgx.Conn, remote *backup.S3,
	workerLoop *worker.CheckpointWorker, sequence uint64,
) {
	t.Helper()
	conflicting := []byte("conflicting previously stored checkpoint")
	must(t, remote.PutCheckpoint(ctx, sequence, conflicting))
	for range 2 {
		requireError(t, workerLoop.ReplicateOnce(ctx, time.Now()), worker.ErrCheckpointFork)
	}
	raw, err := remote.GetCheckpoint(ctx, sequence)
	must(t, err)
	if !bytes.Equal(raw, conflicting) {
		t.Fatal("worker overwrote a checkpoint on the forked destination")
	}
	var delayed, recovered, forked int
	must(t, admin.QueryRow(ctx, `SELECT
		count(*) FILTER (WHERE action='checkpoint-replication-delayed' AND safe_fields->>'sequence'='1'),
		count(*) FILTER (WHERE action='checkpoint-replication-recovered' AND safe_fields->>'sequence'='1'),
		count(*) FILTER (WHERE action='checkpoint-replication-fork' AND safe_fields->>'sequence'=$2)
		FROM codename.installation_audit WHERE installation_id=$1`, installation, strconv.FormatUint(sequence, 10)).
		Scan(&delayed, &recovered, &forked))
	if delayed != 1 || recovered != 1 || forked != 1 {
		t.Fatalf("checkpoint audits: delayed=%d recovered=%d forked=%d", delayed, recovered, forked)
	}
}

func TestBackupCreateVerifyLiveMinIO(t *testing.T) {
	const bucket = "archive-bucket"
	ctx, endpoint, access, secret := testkit.S3(t, bucket)
	dbctx, dsn := testkit.Postgres(t)
	source, err := pgx.Connect(dbctx, dsn)
	must(t, err)
	defer func() { _ = source.Close(t.Context()) }()
	installBackupSchema(t, dbctx, source)
	dump := testkit.BackupLogin(t, dbctx, source, dsn)
	_, err = source.Exec(dbctx, "CREATE DATABASE backup_rehearsal TEMPLATE template0")
	must(t, err)
	targetDSN, err := url.Parse(dsn)
	must(t, err)
	targetDSN.Path = "/backup_rehearsal"

	credential := secretvalue.New([]byte(secret))
	defer credential.Destroy()
	client := &http.Client{Transport: &http.Transport{}}
	defer client.CloseIdleConnections()
	out := s3LiveEgress{t: t, client: client, fixtureURL: endpoint, wantHost: "s3.example.test", wantDial: "s3.example.test:443"}
	store, err := backup.NewS3(out, backup.S3Config{
		Endpoint: "https://s3.example.test", Region: "us-east-1", Bucket: bucket, Prefix: "approved", AccessKeyID: access,
		SecretKey: credential,
	})
	must(t, err)
	dir := privateDir(t)
	archive, err := backup.NewArchive(store, dir, 16*backup.ObjectSize)
	must(t, err)
	recipient, recoveryKey, err := backup.GenerateRecoveryKey()
	must(t, err)
	defer recoveryKey.Destroy()
	public, sign := newSigningKey(t)
	org := work.ID{7, 9}
	created, err := archive.CreateForOrganization(ctx, postgresTool(t, dir, dump), installation, org, now, recipient, sign)
	must(t, err)
	loaded, err := archive.LoadManifest(ctx, created.Digest, installation, public, recoveryKey)
	must(t, err)
	if loaded.Organization == nil || *loaded.Organization != org || loaded.EncryptedDigest != created.EncryptedDigest ||
		loaded.EncryptedDigest == (work.Digest{}) {
		t.Fatal("MinIO manifest lost its signed scope or encrypted digest")
	}
	recovered, err := pgx.Connect(dbctx, targetDSN.String())
	must(t, err)
	defer func() { _ = recovered.Close(t.Context()) }()
	_, err = recovered.Exec(dbctx, testkit.PostgresRoleSQL(t, "../../../db", "backup_rehearsal", false))
	must(t, err)
	target := postgresTool(t, dir, targetDSN.String())
	passwordless := *targetDSN
	login := targetDSN.User.Username()
	passwordless.User = url.User(login)
	passfile := filepath.Join(dir, login+".passfile")
	must(t, postgres.OnEmptyBackupTarget(ctx, passwordless.String(), passfile, "", func(ctx context.Context) error {
		return archive.Restore(ctx, loaded, installation, public, recoveryKey, target)
	}, nil))
	requireError(t, postgres.OnEmptyBackupTarget(ctx, passwordless.String(), passfile, "", func(context.Context) error {
		t.Fatal("a rehearse request reused a populated database")
		return nil
	}, nil), errcode.BACKUP001)
	if !maps.Equal(tableCounts(t, dbctx, source), tableCounts(t, dbctx, recovered)) {
		t.Fatal("MinIO archive did not reconstruct the database")
	}
	checkBackupACL(t, dbctx, recovered)
}
