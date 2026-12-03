//go:build integration

package postgres_test

import (
	"context"
	"crypto/rand"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/codename-dev/codename/internal/domain/identity"
	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
)

func (f *apiFixture) checkBackupConfiguration(t *testing.T, admin *pgx.Conn, ctx context.Context, auth *identity.Service,
	scope model.ScopeRef, approver *planApprover, clock *testClock, human, limited string) {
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
	f.approveBackupConfig(t, auth, clock, approver, scope, human, plan)
	f.applyBackupConfig(t, human, plan)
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
	f.approveBackupConfig(t, auth, clock, approver, scope, human, plan)
	f.applyBackupConfig(t, human, plan)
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
		plan.Status.Phase != server.ChangePlanStatusPhaseAwaitingApproval ||
		len(plan.Status.Diff) != 1 || len(plan.Status.RequiredApprovals) != 1 {
		t.Fatalf("configuration plan lacks a bound review and human approval: %+v", plan)
	}
	var shown server.ChangePlan
	f.call(t, false, "GET", "/api/v1/change-plans/"+plan.Metadata.Uid.String(), token, nil, 200, &shown)
	return plan
}

// approveBackupConfig has a second human approve the creator's plan: the creator never approves it.
func (f *apiFixture) approveBackupConfig(t *testing.T, auth *identity.Service, clock *testClock, approver *planApprover,
	scope model.ScopeRef, creator string, plan server.ChangePlan) server.UID {
	t.Helper()
	planPath := "/api/v1/change-plans/" + plan.Metadata.Uid.String()
	f.callHeaders(t, false, "POST", planPath+"/apply", creator, map[string]string{}, applyTag(plan), 403, nil)
	var page server.ApprovalPage
	org := "/api/v1/organizations/" + f.org.String()
	f.call(t, false, "GET", org+"/approvals", approver.token, nil, 200, &page)
	var approval server.UID
	for _, item := range page.Items {
		if item.Spec.PlanRef == plan.Metadata.Uid {
			approval = item.Metadata.Uid
			break
		}
	}
	if approval == (server.UID{}) {
		t.Fatal("backup configuration approval was not listed")
	}
	digest, err := plans.ParseIfMatch(applyTag(plan)["If-Match"])
	require(t, err)
	intent, err := plans.ApprovalIntent(scope, []plans.ApprovalItem{{
		ID: work.ID(approval), PlanID: model.PlanID(plan.Metadata.Uid), Digest: digest,
	}}, false)
	require(t, err)
	headers := applyTag(plan)
	headers["Codename-Step-Up"] = approver.prove(t, auth, clock, intent)
	f.callHeaders(t, false, "POST", org+"/approvals/"+approval.String()+"/approve", approver.token,
		map[string]string{}, headers, 200, &server.Approval{})
	return approval
}

func (f *apiFixture) applyBackupConfig(t *testing.T, token string, plan server.ChangePlan) {
	t.Helper()
	approval := "/api/v1/organizations/" + f.org.String() + "/approvals"
	var page server.ApprovalPage
	f.call(t, false, "GET", approval, token, nil, 200, &page)
	var id server.UID
	for _, item := range page.Items {
		if item.Spec.PlanRef == plan.Metadata.Uid {
			id = item.Metadata.Uid
			break
		}
	}
	var operation, replay server.Operation
	path := "/api/v1/change-plans/" + plan.Metadata.Uid.String() + "/apply"
	input := map[string]string{"approvalRef": id.String()}
	bad := applyTag(plan)
	bad["If-Match"] = plans.ETag(work.Digest{1})
	f.callHeaders(t, false, "POST", path, token, input, bad, 412, nil)
	key := applyTag(plan)
	f.callHeaders(t, false, "POST", path, token, input, key, 202, &operation)
	f.callHeaders(t, false, "POST", path, token, input, key, 202, &replay)
	if operation.Metadata.Uid != replay.Metadata.Uid || operation.Status == nil || operation.Status.Phase != server.OperationPhaseSucceeded {
		t.Fatalf("configuration apply did not complete atomically: %+v, replay: %+v", operation, replay)
	}
}
