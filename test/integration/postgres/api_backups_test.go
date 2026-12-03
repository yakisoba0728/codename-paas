//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/client/cli"
	"github.com/codename-dev/codename/internal/gen/openapi/client"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

type backupFixture struct {
	project, environment, server, volume, secret, credential, destination, policy, plan, operation, backup work.ID
}

func seedBackupResources(t *testing.T, ctx context.Context, admin *pgx.Conn, installation, org, actor work.ID) backupFixture {
	t.Helper()
	f := backupFixture{
		project: newFixtureID(t), environment: newFixtureID(t), server: newFixtureID(t), volume: newFixtureID(t),
		secret: newFixtureID(t), credential: newFixtureID(t), destination: newFixtureID(t), policy: newFixtureID(t),
		plan: newFixtureID(t), operation: newFixtureID(t), backup: newFixtureID(t),
	}
	tx, err := admin.Begin(ctx)
	require(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	queries := []struct {
		sql  string
		args []any
	}{
		{"INSERT INTO codename.projects (org_id,id,name) VALUES ($1,$2,'backup-project')", []any{org, f.project}},
		{"INSERT INTO codename.environments (org_id,project_id,id,name) VALUES ($1,$2,$3,'backup-env')", []any{org, f.project, f.environment}},
		{"INSERT INTO codename.servers (org_id,id,name,roles,network_provider) VALUES ($1,$2,'backup-volume-server','{workload}','byo')", []any{org, f.server}},
		{"INSERT INTO codename.volume_claims (org_id,project_id,environment_id,id,name,server_id,size_bytes) VALUES ($1,$2,$3,$4,'data',$5,1073741824)", []any{org, f.project, f.environment, f.volume, f.server}},
		{"INSERT INTO codename.secret_refs (org_id,id,secret_key,delivery_mode) VALUES ($1,$2,'BACKUP_STORE','file')", []any{org, f.secret}},
		{"INSERT INTO codename.secret_versions (org_id,secret_id,id,version_no,purpose) VALUES ($1,$2,$3,1,'backup')", []any{org, f.secret, f.credential}},
		{"INSERT INTO codename.backup_destinations (org_id,id,installation_id,name,endpoint,bucket,prefix,credential_version_id) VALUES ($1,$2,$3,'backup-target','https://s3.example.test','backup-bucket','cp',$4)", []any{org, f.destination, installation, f.credential}},
		{"INSERT INTO codename.backup_policies (org_id,id,installation_id,name,destination_id,retention_days) VALUES ($1,$2,$3,'daily',$4,14)", []any{org, f.policy, installation, f.destination}},
		{`INSERT INTO codename.change_plans (org_id,id,actor_id,actor_kind,action,subject_kind,subject_id,input_digest,diff_digest,plan_digest,typed_input,sanitized_diff,base_generation,base_policy_generation,trust_generation,risk_level,impact,change_count,phase,expires_at)
		  VALUES ($1,$2,$3,'human','planBackupCreate','BackupPolicy',$4,$5,$5,$5,'{}','[]',1,1,1,'change','instant',1,'Applied',now()+interval '1 minute')`, []any{org, f.plan, actor, f.policy, bytes.Repeat([]byte{1}, 32)}},
		{`INSERT INTO codename.operations (org_id,id,plan_id,plan_digest,actor_id,subject_kind,subject_id,action,scope_kind,authority,authority_ref,trust_generation,policy_generation,phase,finished_at)
		  VALUES ($1,$2,$3,$4,$5,'BackupPolicy',$6,'planBackupCreate','organization','managed',$5,1,1,'Succeeded',now())`, []any{org, f.operation, f.plan, bytes.Repeat([]byte{1}, 32), actor, f.policy}},
		{`INSERT INTO codename.backups (org_id,id,installation_id,policy_id,operation_id,phase,encrypted_manifest_digest,encrypted_artifact_digest,object_key,completed_at,verified_at)
		  VALUES ($1,$2,$3,$4,$5,'Verified',$6,$6,'internal-storage-key',now(),now())`, []any{org, f.backup, installation, f.policy, f.operation, bytes.Repeat([]byte{2}, 32)}},
	}
	for _, query := range queries {
		_, err = tx.Exec(ctx, query.sql, query.args...)
		require(t, err)
	}
	require(t, tx.Commit(ctx))
	return f
}

func (f *apiFixture) checkBackupResources(t *testing.T, admin *pgx.Conn, installation, otherOrg work.ID, human, limited string) {
	t.Helper()
	own := seedBackupResources(t, f.ctx, admin, installation, f.org, f.subject)
	other := seedBackupResources(t, f.ctx, admin, installation, otherOrg, f.subject)
	prefix := "/api/v1/organizations/" + f.org.String() + "/projects/" + own.project.String() + "/environments/"
	tests := []struct {
		path       string
		own, other work.ID
	}{
		{"/api/v1/backups", own.backup, other.backup},
		{"/api/v1/backup-destinations", own.destination, other.destination},
		{"/api/v1/backup-policies", own.policy, other.policy},
		{prefix + own.environment.String() + "/volume-claims", own.volume, other.volume},
	}
	for _, test := range tests {
		t.Run(test.path, func(t *testing.T) {
			var page struct {
				Items         []json.RawMessage
				NextPageToken string
			}
			f.call(t, false, "GET", test.path, human, nil, 200, &page)
			if len(page.Items) != 1 || !bytes.Contains(page.Items[0], []byte(test.own.String())) {
				t.Fatalf("incorrect scoped list: %s", page.Items)
			}
			var resource json.RawMessage
			f.call(t, false, "GET", test.path+"/"+test.own.String(), human, nil, 200, &resource)
			for _, private := range []string{own.credential.String(), "internal-storage-key", "s3.example.test"} {
				if bytes.Contains(resource, []byte(private)) {
					t.Errorf("resource contained private value %q", private)
				}
			}
			f.call(t, false, "GET", test.path+"/"+test.other.String(), human, nil, 404, nil)
			f.call(t, false, "GET", test.path+"?pageSize=0", human, nil, 400, nil)
			f.call(t, false, "GET", test.path+"/invalid", human, nil, 400, nil)
			f.call(t, false, "GET", test.path, limited, nil, 404, nil)
			f.call(t, false, "GET", test.path+"/"+test.own.String(), limited, nil, 404, nil)
		})
	}
	f.call(t, false, "GET", prefix+other.environment.String()+"/volume-claims", human, nil, 404, nil)

	_, err := admin.Exec(f.ctx, `INSERT INTO codename.backup_destinations (org_id,id,installation_id,name,endpoint,bucket,credential_version_id)
		 VALUES ($1,$2,$3,'secondary','https://s3.example.test','secondary-bucket',$4)`, f.org, newFixtureID(t), installation, own.credential)
	require(t, err)
	var first, second server.BackupDestinationSummaryPage
	f.call(t, false, "GET", "/api/v1/backup-destinations?pageSize=1", human, nil, 200, &first)
	if len(first.Items) != 1 || first.NextPageToken == nil {
		t.Fatalf("expected one destination and a cursor: %+v", first)
	}
	query := "?pageSize=1&pageToken=" + url.QueryEscape(*first.NextPageToken)
	f.call(t, false, "GET", "/api/v1/backup-destinations"+query, human, nil, 200, &second)
	if len(second.Items) != 1 || second.NextPageToken != nil || first.Items[0].Uid == second.Items[0].Uid {
		t.Fatalf("incorrect next destination page: %+v", second)
	}
	f.call(t, false, "GET", "/api/v1/backup-policies"+query, human, nil, 400, nil)
	destPath := "/api/v1/backup-destinations/" + own.destination.String() + "/verify"
	f.call(t, false, "POST", destPath, human, map[string]any{}, 503, nil)
	f.call(t, false, "POST", destPath, limited, map[string]any{}, 404, nil)
	f.call(t, false, "POST", destPath, human, map[string]any{"endpoint": "https://other.example.test"}, 422, nil)
	f.call(t, false, "POST", "/api/v1/backup-destinations/"+other.destination.String()+"/verify", human, map[string]any{}, 404, nil)
	f.checkBackupProbeWorker(t, admin, installation, otherOrg, own, other, human)
	f.checkBackupCLI(t, human, own.backup)
}

func (f *apiFixture) checkBackupCLI(t *testing.T, token string, backup work.ID) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	options := cli.Options{
		Stdout: &stdout, Stderr: &stderr,
		Getenv: func(name string) string {
			return map[string]string{"CODENAME_SERVER": "https://management.example.test", "CODENAME_TOKEN": token}[name]
		},
		NewClient: func(_ context.Context, connection cli.Connection) (client.ClientInterface, error) {
			return client.NewClient(f.origin, client.WithHTTPClient(f.management), client.WithRequestEditorFn(func(_ context.Context, request *http.Request) error {
				return connection.Credential.Reveal(func(raw []byte) error {
					request.Header.Set("Authorization", "Bearer "+string(raw))
					return nil
				})
			}))
		},
	}
	if code := cli.Run(f.ctx, []string{"backup", "show", backup.String(), "-o", "json"}, options); code != 0 {
		t.Fatalf("backup show exited %d: %s", code, stderr.String())
	}
	var result server.Backup
	require(t, json.Unmarshal(stdout.Bytes(), &result))
	if work.ID(result.Metadata.Uid) != backup || result.Status == nil || result.Status.Phase != server.BackupStatusPhaseVerified || result.Status.VerifiedAt == nil {
		t.Fatalf("CLI did not return the verified backup: %+v", result)
	}
}

func (f *apiFixture) checkBackupProbeWorker(t *testing.T, admin *pgx.Conn, installation, otherOrg work.ID, own, other backupFixture, human string) {
	t.Helper()
	_, err := admin.Exec(f.ctx, `INSERT INTO codename.secret_payloads(org_id,version_id,key_id,ciphertext,purpose)
		VALUES ($1,$2,'fixture',$3,'backup'),($4,$5,'fixture',$3,'backup')`,
		f.org, own.credential, bytes.Repeat([]byte{3}, 32), otherOrg, other.credential)
	require(t, err)
	store, err := postgres.OpenWorker(f.ctx, f.workerDSN, installation, 2, postgres.DefaultLeaseTTL)
	require(t, err)
	defer store.Close()
	const generation = 1
	seedBackupCheckpoint(t, f.ctx, admin, installation, f.org, generation)
	t.Cleanup(func() {
		_, err := admin.Exec(f.ctx, "DELETE FROM codename.recovery_checkpoint_destinations WHERE installation_id=$1", installation)
		require(t, err)
	})
	probe := ports.BackupProbe{Organization: f.org, Destination: own.destination,
		Subject: ports.SubjectID(f.subject), Request: ports.RequestID(newFixtureID(t)), Generation: 1}
	verify := func(_ context.Context, grant postgres.BackupProbeGrant) error {
		if grant.Checkpoint.CredentialGeneration != generation || grant.Checkpoint.Organization != f.org ||
			grant.Checkpoint.VerifiedAt.IsZero() {
			t.Fatal("probe did not load the verified checkpoint credential generation")
		}
		if grant.Scope.OrganizationID != f.org || grant.Version.VersionID != own.credential ||
			grant.Bucket != "backup-bucket" || grant.Prefix != "cp" || grant.Payload.KeyID != "fixture" {
			t.Fatalf("worker loaded another credential or destination: %+v", grant.Scope)
		}
		return nil
	}
	result, err := store.ProbeBackupDestination(f.ctx, probe, verify)
	require(t, err)
	if !result.Reachable || result.CheckedAt.IsZero() {
		t.Fatalf("worker did not record the verified destination: %+v", result)
	}
	failure, err := store.ProbeBackupDestination(f.ctx, probe, func(context.Context, postgres.BackupProbeGrant) error {
		return errors.New("synthetic provider failure")
	})
	require(t, err)
	if failure.Reachable || failure.CheckedAt.Before(result.CheckedAt) {
		t.Fatalf("worker did not report the failed probe: %+v", failure)
	}
	var destination server.BackupDestinationSummary
	f.call(t, false, "GET", "/api/v1/backup-destinations/"+own.destination.String(), human, nil, 200, &destination)
	if destination.CheckedAt == nil || !destination.CheckedAt.Equal(result.CheckedAt) {
		t.Fatalf("failed probe replaced the last successful observation: %+v", destination)
	}

	wrong := probe
	wrong.Generation++
	_, err = store.ProbeBackupDestination(f.ctx, wrong, verify)
	expectCode(t, err, errcode.RES001)
	wrong = probe
	wrong.Organization, wrong.Destination = otherOrg, other.destination
	_, err = store.ProbeBackupDestination(f.ctx, wrong, verify)
	expectCode(t, err, errcode.RES001)
}

func seedBackupCheckpoint(t *testing.T, ctx context.Context, admin *pgx.Conn, installation, org work.ID, generation int64) {
	t.Helper()
	_, err := admin.Exec(ctx, `INSERT INTO codename.recovery_checkpoint_destinations
(installation_id,org_id,endpoint,bucket,verified_at,credential_generation)
VALUES ($1,$2,'https://s3.example.test','checkpoints',statement_timestamp(),$3)`, installation, org, generation)
	require(t, err)
}
