//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/queue"
	"github.com/codename-dev/codename/internal/domain/identity"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/testkit"
)

func TestPostgresBackupAPI(t *testing.T) {
	ctx, adminDSN := testkit.Postgres(t)
	admin := connect(t, ctx, adminDSN)
	root, err := filepath.Abs("../../..")
	require(t, err)
	dsns := provision(t, ctx, admin, adminDSN)
	env := migrationEnv(t, dsns["migrator"], "codename_migrator")
	run(t, ctx, os.Getenv("CN_TEST_GOOSE"), "-env", env, "-dir", filepath.Join(root, "db/migrations"),
		"-table", "codename_migrations.goose_db_version", "-timeout", "30s", "up")
	testAPIProcess(t, ctx, admin, root, dsns, true)
}

func (f *apiFixture) checkBackupJobs(t *testing.T, admin *pgx.Conn, ctx context.Context, auth *identity.Service,
	scope model.ScopeRef, session ports.HumanSession, clock *testClock, token, limited string) {
	t.Helper()
	_, err := admin.Exec(ctx, "UPDATE codename.installations SET isolation_profile='evaluation' WHERE id=$1", scope.InstallationID)
	require(t, err)
	defer func() {
		_, err := admin.Exec(ctx, "UPDATE codename.installations SET isolation_profile='standard' WHERE id=$1", scope.InstallationID)
		require(t, err)
	}()
	provisionBackupRiver(t, ctx, f.migratorDSN, scope.InstallationID)
	policy, destination := seedBackupJobPolicy(t, ctx, admin, scope)
	store, err := postgres.OpenWorker(ctx, f.workerDSN, scope.InstallationID, 4, postgres.DefaultLeaseTTL)
	require(t, err)
	defer store.Close()
	dispatcher, err := queue.NewRiver(store.QueuePool(), store.DispatchBinder, queue.RiverConfig{BackupOnly: true})
	require(t, err)
	jobCtx, stop := context.WithCancel(ctx)
	defer stop()
	done := make(chan error, 1)
	completed := make(chan work.ID, 4)
	go func() {
		done <- dispatcher.Consume(jobCtx, consumeBackupFixture(store, scope, destination, completed))
	}()
	defer func() {
		stop()
		require(t, <-done)
	}()

	createURL := "/api/v1/backups/plan"
	create := server.BackupCreatePlan{PolicyRef: server.UID(policy), BaseGeneration: 1}
	f.callHeaders(t, false, "POST", createURL, limited, create, newPlanKey(), 404, nil)
	wrong := create
	wrong.BaseGeneration = 4
	f.callHeaders(t, false, "POST", createURL, token, wrong, newPlanKey(), 409, nil)
	wrong.PolicyRef = server.UID(newFixtureID(t))
	f.callHeaders(t, false, "POST", createURL, token, wrong, newPlanKey(), 404, nil)
	createPlan := f.reviewBackupConfig(t, createURL, token, create)
	step := max(clock.now.Unix()/30, f.step+19) + 1
	approval := f.approveBackupConfig(t, ctx, auth, scope, session, clock, token, createPlan, step)
	backupID := f.applyBackupJob(t, ctx, admin, dispatcher, completed, token, createPlan, approval)
	var record server.Backup
	backupURL := "/api/v1/backups/" + backupID.String()
	f.call(t, false, "GET", backupURL, token, nil, 200, &record)
	if record.Status == nil || record.Status.Phase != server.BackupStatusPhaseSucceeded || record.Status.ArtifactDigest == nil {
		t.Fatalf("worker did not publish backup result: %+v", record.Status)
	}

	verifyURL := backupURL + "/verify/plan"
	f.callHeaders(t, false, "POST", verifyURL, limited, server.BaseGeneration{BaseGeneration: 1}, newPlanKey(), 404, nil)
	f.callHeaders(t, false, "POST", verifyURL, token, server.BaseGeneration{BaseGeneration: 0}, newPlanKey(), 422, nil)
	f.callHeaders(t, false, "POST", "/api/v1/backups/"+newFixtureID(t).String()+"/verify/plan", token, server.BaseGeneration{BaseGeneration: 1}, newPlanKey(), 404, nil)
	verifyPlan := f.reviewBackupConfig(t, verifyURL, token, server.BaseGeneration{BaseGeneration: 1})
	approval = f.approveBackupConfig(t, ctx, auth, scope, session, clock, token, verifyPlan, step+1)
	f.applyBackupJob(t, ctx, admin, dispatcher, completed, token, verifyPlan, approval)
	f.call(t, false, "GET", backupURL, token, nil, 200, &record)
	if record.Status == nil || record.Status.Phase != server.BackupStatusPhaseVerified || record.Status.VerifiedAt == nil {
		t.Fatalf("worker did not record backup verification: %+v", record.Status)
	}
	var audit, evidence int
	require(t, admin.QueryRow(ctx, `SELECT count(*) FROM codename.audit_events
		WHERE org_id=$1 AND action IN ('planBackupCreate','planBackupVerify') AND result='completed'`, scope.OrganizationID).Scan(&audit))
	require(t, admin.QueryRow(ctx, "SELECT count(*) FROM codename.backup_verifications WHERE org_id=$1 AND backup_id=$2 AND result_code IS NULL",
		scope.OrganizationID, backupID).Scan(&evidence))
	if audit != 2 || evidence != 1 {
		t.Fatalf("missing worker audit or verification evidence: %d, %d", audit, evidence)
	}
	t.Run("WorkerRejectsStaleAuthorityAndInvalidEvidence", func(t *testing.T) {
		next := step + 2
		apply := func(t *testing.T, path string, input any) work.ID {
			t.Helper()
			plan := f.reviewBackupConfig(t, path, token, input)
			approval := f.approveBackupConfig(t, ctx, auth, scope, session, clock, token, plan, next)
			next++
			return f.acceptBackupJob(t, token, plan, approval)
		}
		verifyFailed := apply(t, verifyURL, server.BaseGeneration{BaseGeneration: 1})
		checkBackupWorkerInvalidEvidence(t, ctx, admin, store, scope, backupID, verifyFailed)
		unknown := apply(t, createURL, create)
		checkBackupWorkerUnknownArchive(t, ctx, admin, store, scope, unknown)
		stale := apply(t, createURL, create)
		checkBackupWorkerStalePolicy(t, ctx, admin, store, scope, policy, stale)
	})
}

func consumeBackupFixture(store *postgres.Store, scope model.ScopeRef, destination work.ID, completed chan<- work.ID) ports.DispatchHandler {
	return func(ctx context.Context, notice ports.DispatchNotice) error {
		job, found, err := store.FindBackupJob(ctx, notice, scope.InstallationID)
		if err != nil {
			return err
		}
		if !found {
			return errors.New("River dispatched another operation in the backup queue")
		}
		fence, grant, err := store.StartBackupJob(ctx, job)
		if err != nil {
			return err
		}
		input := job.ArchiveRequest(grant, work.Digest{1})
		if grant.Destination != destination || grant.Scope.OrganizationID != scope.OrganizationID || !input.Valid() {
			return errors.New("worker loaded an unapproved backup destination")
		}
		output := ports.BackupArchiveResult{Artifact: work.Digest{2}, Manifest: work.Digest{3}}
		if job.IsVerification() && (input.Artifact != output.Artifact || input.Manifest != output.Manifest) {
			return errors.New("verification did not bind the created artifact")
		}
		renewed, err := store.RenewBackupJob(ctx, job, fence)
		if err != nil {
			return err
		}
		if err := store.FinishBackupJob(ctx, job, fence, output, nil); !errors.Is(err, postgres.ErrFenceLost) {
			return fmt.Errorf("backup completion with superseded lease returned %v", err)
		}
		if err := store.FinishBackupJob(ctx, job, renewed, output, nil); err != nil {
			return err
		}
		completed <- input.Operation
		return nil
	}
}

func provisionBackupRiver(t *testing.T, ctx context.Context, dsn string, installation work.ID) {
	t.Helper()
	config, err := pgxpool.ParseConfig(dsn)
	require(t, err)
	config.ConnConfig.RuntimeParams["role"] = "codename_migrator"
	config.ConnConfig.RuntimeParams["search_path"] = "codename,pg_catalog"
	pool, err := pgxpool.NewWithConfig(ctx, config)
	require(t, err)
	defer pool.Close()
	require(t, queue.Migrate(ctx, pool))
	acl := strings.Replace(read(t, "../../../db/river-access.sql"), `:'INSTALLATION_ID'`, "'"+installation.String()+"'", 1)
	_, err = pool.Exec(ctx, acl)
	require(t, err)
}

func seedBackupJobPolicy(t *testing.T, ctx context.Context, admin *pgx.Conn, scope model.ScopeRef) (work.ID, work.ID) {
	t.Helper()
	secret, version, policy, destination := newFixtureID(t), newFixtureID(t), newFixtureID(t), newFixtureID(t)
	org, install := scope.OrganizationID, scope.InstallationID
	queries := []struct {
		sql  string
		args []any
	}{
		{"INSERT INTO codename.secret_refs (org_id,id,secret_key,delivery_mode) VALUES ($1,$2,'ARCHIVE_WORKER','file')", []any{org, secret}},
		{"INSERT INTO codename.secret_versions (org_id,id,secret_id,version_no,purpose) VALUES ($1,$2,$3,1,'backup')", []any{org, version, secret}},
		{"INSERT INTO codename.secret_payloads (org_id,version_id,key_id,ciphertext,purpose) VALUES ($1,$2,'fixture',$3,'backup')", []any{org, version, bytes.Repeat([]byte{1}, 32)}},
		{`INSERT INTO codename.backup_destinations (org_id,id,installation_id,name,endpoint,bucket,prefix,credential_version_id)
		  VALUES ($1,$2,$3,'job-fixture','https://s3.example.test','archive-bucket','jobs',$4)`, []any{org, destination, install, version}},
		{`INSERT INTO codename.backup_policies (org_id,id,installation_id,name,destination_id,retention_days)
		  VALUES ($1,$2,$3,'job-fixture',$4,14)`, []any{org, policy, install, destination}},
	}
	for _, query := range queries {
		_, err := admin.Exec(ctx, query.sql, query.args...)
		require(t, err)
	}
	return policy, destination
}

func (f *apiFixture) applyBackupJob(t *testing.T, ctx context.Context, admin *pgx.Conn, dispatcher *queue.River, completed <-chan work.ID,
	token string, plan server.ChangePlan, approval server.UID) work.ID {
	t.Helper()
	op := f.acceptBackupJob(t, token, plan, approval)
	var outbox stringID
	require(t, admin.QueryRow(ctx, `SELECT id::text FROM codename.outbox WHERE org_id=$1 AND operation_id=$2`, f.org, op).Scan(&outbox))
	require(t, dispatcher.Dispatch(ctx, ports.DispatchRef{OrganizationID: f.org, OutboxID: work.ID(outbox)}))
	select {
	case observed := <-completed:
		if observed != op {
			t.Fatal("River completed a different backup operation")
		}
	case <-time.After(10 * time.Second):
		var phase, reason string
		require(t, admin.QueryRow(ctx, "SELECT phase::text,coalesce(reason,'') FROM codename.operations WHERE org_id=$1 AND id=$2", f.org, op).Scan(&phase, &reason))
		t.Fatalf("River did not finish backup operation: %s %s", phase, reason)
	}
	var settled server.Operation
	f.call(t, false, "GET", "/api/v1/operations/"+op.String(), token, nil, 200, &settled)
	if settled.Status == nil || settled.Status.Phase != server.OperationPhaseSucceeded {
		t.Fatalf("backup operation did not settle: %+v", settled.Status)
	}
	return op
}

func (f *apiFixture) acceptBackupJob(t *testing.T, token string, plan server.ChangePlan, approval server.UID) work.ID {
	t.Helper()
	path := "/api/v1/change-plans/" + plan.Metadata.Uid.String() + "/apply"
	body := map[string]string{"approvalRef": approval.String()}
	headers := applyTag(plan)
	var operation, replay server.Operation
	f.callHeaders(t, false, "POST", path, token, body, headers, 202, &operation)
	f.callHeaders(t, false, "POST", path, token, body, headers, 202, &replay)
	if operation.Metadata.Uid != replay.Metadata.Uid || operation.Status == nil || operation.Status.Phase != server.OperationPhaseQueued {
		t.Fatal("apply did not produce one queued operation")
	}
	return work.ID(operation.Metadata.Uid)
}
