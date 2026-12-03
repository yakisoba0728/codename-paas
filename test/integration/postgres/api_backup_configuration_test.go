//go:build integration

package postgres_test

import (
	"context"
	"crypto/rand"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/ports"
)

func (f *apiFixture) checkBackupConfiguration(t *testing.T, admin *pgx.Conn, ctx context.Context,
	scope model.ScopeRef, human, limited string, prove func(*testing.T, ports.ActionIntent) string) {
	t.Helper()
	secret, credential := newFixtureID(t), newFixtureID(t)
	_, err := admin.Exec(ctx, "INSERT INTO codename.secret_refs (org_id,id,secret_key,delivery_mode) VALUES ($1,$2,'OTHER_BACKUP_STORE','file')",
		f.org, secret)
	require(t, err)
	_, err = admin.Exec(ctx, "INSERT INTO codename.secret_versions (org_id,secret_id,id,version_no,purpose) VALUES ($1,$2,$3,1,'backup')",
		f.org, secret, credential)
	require(t, err)
	destinations := "/api/v1/backup-destinations"
	dest := server.S3DestinationPlan{
		Name: "configured", Endpoint: "https://s3.example.test", Bucket: "backup-configured",
		Prefix: new("daily"), CredentialRef: server.UID(credential),
	}
	f.callHeaders(t, false, "POST", destinations+"/plan", limited, dest, newPlanKey(), 404, nil)
	invalid := dest
	invalid.CredentialRef = server.UID(newFixtureID(t))
	f.callHeaders(t, false, "POST", destinations+"/plan", human, invalid, newPlanKey(), 422, nil)
	invalid = dest
	invalid.Prefix = new("../other")
	f.callHeaders(t, false, "POST", destinations+"/plan", human, invalid, newPlanKey(), 422, nil)
	invalid = dest
	invalid.BaseGeneration = 1
	f.callHeaders(t, false, "POST", destinations+"/plan", human, invalid, newPlanKey(), 409, nil)

	plan := f.reviewBackupConfig(t, destinations+"/plan", human, dest)
	f.requireAppliedBackupConfiguration(t, f.applyHumanPlan(t, admin, scope, human, plan, prove))
	var loaded server.BackupDestinationSummary
	f.call(t, false, "GET", destinations+"/"+plan.Metadata.Uid.String(), human, nil, 200, &loaded)
	if loaded.Name != dest.Name || loaded.Bucket != dest.Bucket || loaded.CheckedAt != nil {
		t.Fatalf("destination was not applied: %+v", loaded)
	}

	policies := "/api/v1/backup-policies"
	policy := server.BackupPolicyPlan{Name: "configured-daily", Spec: server.BackupPolicySpec{
		DestinationRef: loaded.Uid, TargetRef: server.UID(scope.InstallationID), Schedule: "daily", RetentionDays: 14,
	}}
	f.callHeaders(t, false, "POST", policies+"/plan", limited, policy, newPlanKey(), 404, nil)
	invalidPolicy := policy
	invalidPolicy.Spec.DestinationRef = server.UID(newFixtureID(t))
	f.callHeaders(t, false, "POST", policies+"/plan", human, invalidPolicy, newPlanKey(), 404, nil)
	invalidPolicy = policy
	invalidPolicy.Spec.RetentionDays = 0
	f.callHeaders(t, false, "POST", policies+"/plan", human, invalidPolicy, newPlanKey(), 422, nil)
	f.callHeaders(t, false, "POST", policies+"/plan", human, policy, newPlanKey(), 422, nil)

	_, err = admin.Exec(ctx, "UPDATE codename.installations SET isolation_profile='evaluation' WHERE id=$1", scope.InstallationID)
	require(t, err)
	defer func() {
		_, err := admin.Exec(ctx, "UPDATE codename.installations SET isolation_profile='standard' WHERE id=$1", scope.InstallationID)
		require(t, err)
	}()
	plan = f.reviewBackupConfig(t, policies+"/plan", human, policy)
	f.requireAppliedBackupConfiguration(t, f.applyHumanPlan(t, admin, scope, human, plan, prove))
	var configured server.BackupPolicy
	f.call(t, false, "GET", policies+"/"+plan.Metadata.Uid.String(), human, nil, 200, &configured)
	if configured.Spec.DestinationRef != loaded.Uid || configured.Spec.RetentionDays != 14 ||
		configured.Status == nil || len(configured.Status.Conditions) != 1 ||
		configured.Status.Conditions[0].Type != "RecoveryEvidence" {
		t.Fatalf("policy was not applied: %+v", configured)
	}
}

func newPlanKey() map[string]string { return map[string]string{"Idempotency-Key": rand.Text()} }

func (f *apiFixture) reviewBackupConfig(t *testing.T, path, token string, body any) server.ChangePlan {
	t.Helper()
	var plan, replay server.ChangePlan
	key := newPlanKey()
	f.callHeaders(t, false, "POST", path, token, body, key, 201, &plan)
	f.callHeaders(t, false, "POST", path, token, body, key, 201, &replay)
	if replay.Metadata.Uid != plan.Metadata.Uid || plan.Status == nil ||
		plan.Status.Phase != server.ChangePlanStatusPhaseReady ||
		len(plan.Status.Diff) != 1 || len(plan.Status.RequiredApprovals) != 0 {
		t.Fatalf("backup plan lacks a ready review with zero approvals: %+v", plan)
	}
	var shown server.ChangePlan
	f.call(t, false, "GET", "/api/v1/change-plans/"+plan.Metadata.Uid.String(), token, nil, 200, &shown)
	return plan
}

func (f *apiFixture) requireAppliedBackupConfiguration(t *testing.T, operation server.Operation) {
	t.Helper()
	if operation.Status == nil || operation.Status.Phase != server.OperationPhaseSucceeded {
		t.Fatalf("configuration apply did not complete atomically: %+v", operation.Status)
	}
}
