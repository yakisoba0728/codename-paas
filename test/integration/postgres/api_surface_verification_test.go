//go:build integration

package postgres_test

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/cp/bootstrap"
	"github.com/codename-dev/codename/internal/cp/rest"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

func (s *surfaces) seedVerificationResources(t *testing.T) {
	t.Helper()
	org, project, env, app := s.orgID(), s.ref.ProjectID, s.ref.EnvironmentID, s.app
	release := newFixtureID(t)
	_, err := s.admin.Exec(s.ctx, `INSERT INTO codename.releases
(org_id,project_id,environment_id,application_id,id,revision_id,active_revision_id,generation,observed_generation,phase)
SELECT org_id,project_id,environment_id,application_id,$5,id,id,1,1,'Ready' FROM codename.revisions
WHERE (org_id,project_id,environment_id,application_id)=($1,$2,$3,$4)`, org, project, env, app, release)
	require(t, err)
	_, err = s.admin.Exec(s.ctx, `INSERT INTO codename.release_placements
(org_id,project_id,environment_id,application_id,release_id,placement_id) VALUES ($1,$2,$3,$4,$5,$6)`,
		org, project, env, app, release, s.placement)
	require(t, err)
	s.ids["releaseId"] = release.String()
	route := newFixtureID(t)
	tx, err := s.admin.Begin(s.ctx)
	require(t, err)
	defer func() { _ = tx.Rollback(s.ctx) }()
	_, err = tx.Exec(s.ctx, `INSERT INTO codename.routes
(org_id,project_id,environment_id,application_id,service_id,id,host,port_name,exposure_mode,dns_mode,routing_mode,selected_group_id,name)
SELECT org_id,project_id,environment_id,application_id,service_id,$6,'parity.example.test',
'http','edge','manual','single',group_id,'parity-route' FROM codename.placements WHERE org_id=$1 AND id=$5
AND (project_id,environment_id,application_id)=($2,$3,$4)`, org, project, env, app, s.placement, route)
	require(t, err)
	_, err = tx.Exec(s.ctx, `INSERT INTO codename.host_reservations
(host,installation_id,org_id,route_id,reservation_kind,reservation_generation)
VALUES ('parity.example.test',$1,$2,$3,'route',1)`, s.installation, org, route)
	require(t, err)
	require(t, tx.Commit(s.ctx))
	s.ids["routeId"] = route.String()
	secret, version, account := newFixtureID(t), newFixtureID(t), newFixtureID(t)
	_, err = s.admin.Exec(s.ctx, "INSERT INTO codename.secret_refs(org_id,id,secret_key,delivery_mode) VALUES($1,$2,'PARITY_PROVIDER','file')", org, secret)
	require(t, err)
	_, err = s.admin.Exec(s.ctx, "INSERT INTO codename.secret_versions(org_id,secret_id,id,version_no,purpose) VALUES($1,$2,$3,1,'provider-cloudflare')", org, secret, version)
	require(t, err)
	_, err = s.admin.Exec(s.ctx, `INSERT INTO codename.provider_accounts(org_id,id,name,provider_type,provider_account_id,credential_version_id)
VALUES($1,$2,'parity-account','cloudflare','parity-account',$3)`, org, account, version)
	require(t, err)
	s.ids["providerAccountId"] = account.String()
}

func (s *surfaces) withVerificationFixture(t *testing.T, run func(*atomic.Bool)) {
	t.Helper()
	store, err := postgres.Open(s.ctx, s.apiDSN, postgres.API, 4)
	require(t, err)
	defer store.Close()
	key := secretvalue.New(s.key)
	defer key.Destroy()
	backend, err := postgres.NewIdentityStore(store, s.installation, key)
	require(t, err)
	subject, err := model.NewSubject(model.SubjectID(s.installation), model.SubjectHuman)
	require(t, err)
	operator, err := model.NewInstallAction(s.installation, subject, model.InstallBootstrap)
	require(t, err)
	deps := bootstrap.IdentityAPIDependencies(s.auth, backend, operator)
	var failing atomic.Bool
	checkedAt := time.Now().UTC().Truncate(time.Second)
	verification := func() server.Verification {
		status, reason := "True", "Verified"
		if failing.Load() {
			status, reason = "False", "VerificationFailed"
		}
		return server.Verification{CheckedAt: checkedAt, Conditions: []server.Condition{{
			Type: "Verified", Status: server.ConditionStatus(status), Reason: reason, LastTransitionTime: checkedAt,
		}}}
	}
	registeredCluster := s.ids["clusterId"]
	deps.ResolveCluster = func(_ context.Context, _ ports.Principal, org, cluster work.ID) (rest.ClusterBinding, error) {
		if org != s.orgID() || cluster.String() != registeredCluster {
			return rest.ClusterBinding{}, errcode.RES001
		}
		return rest.ClusterBinding{
			OrganizationID: org, ClusterID: cluster, Verifier: verificationCluster{failing: &failing},
			Target: runtime.TargetRef{Kind: work.RuntimeKubernetes, TargetID: cluster, AgentID: cluster},
		}, nil
	}
	deps.VerifyRoute = func(context.Context, ports.Principal, server.VerifyRouteRequestObject) (server.Verification, error) {
		return verification(), nil
	}
	deps.VerifyProviderAccount = func(context.Context, ports.Principal, server.VerifyProviderAccountRequestObject) (server.Verification, error) {
		return verification(), nil
	}
	address := loopbackAddress(t, s.ctx)
	origin := "http://" + address
	ctx, cancel := context.WithCancel(s.ctx)
	defer cancel()
	sealer, _ := fixtureSupplySealer(t, store, key)
	socketDir := t.TempDir()
	require(t, os.Chmod(socketDir, 0o700))
	api, err := bootstrap.StartReleaseAPI(ctx, bootstrap.APIConfig{
		ManagementAddress: address, ManagementOrigin: origin, BootstrapSocket: filepath.Join(socketDir, "parity.sock"),
		AccessProfile: "local", IsolationProfile: "standard", TLSTermination: "local",
	}, deps, bootstrap.ReleaseDependencies{
		Store: store, Identity: backend, Installation: s.installation, CursorKey: work.Digest{1}, PlanKey: key,
		StepUp: s.auth, Confirmation: s.auth.ConsumeConfirmationInTx, SecretStage: sealer,
	})
	require(t, err)
	defer func() {
		cancel()
		require(t, api.Wait())
	}()
	previous := s.origin
	s.origin = origin
	defer func() { s.origin = previous }()
	run(&failing)
}

func (s *surfaces) verificationCases(t *testing.T, failing *atomic.Bool) {
	t.Run("planAppDelete", s.compareDeletePlan)
	token := s.newReader(t, allToolsets)
	for _, tc := range []struct{ operation, parameter string }{
		{"getRelease", "releaseId"}, {"verifyCluster", "clusterId"},
		{"verifyRoute", "routeId"}, {"verifyProviderAccount", "providerAccountId"},
	} {
		t.Run(tc.operation, func(t *testing.T) {
			session := s.mcp(t, token, allToolsets)
			op := s.ops[tc.operation]
			body := ""
			if op.Body {
				body = "{}"
			}
			s.compareVerification(t, token, session, op, body, "ok", "True")
			s.compareVerificationTarget(t, token, session, op, body, tc.parameter, newFixtureID(t).String())
			s.compareVerificationTarget(t, token, session, op, body, "orgId", s.other.String())
			if op.Method == http.MethodPost {
				failing.Store(true)
				defer failing.Store(false)
				if op.ID == "verifyCluster" {
					s.compareVerification(t, token, session, op, body, "E-RUN-002", "")
				} else {
					s.compareVerification(t, token, session, op, body, "ok", "False")
				}
			}
		})
	}
}

func (s *surfaces) compareDeletePlan(t *testing.T) {
	t.Helper()
	app := s.seedUnusedApplication(t, "parity-unused-app")
	original := s.ids["appId"]
	s.ids["appId"] = app.String()
	defer func() { s.ids["appId"] = original }()
	op := s.ops["planAppDelete"]
	body := `{"baseGeneration":1}`
	key := newPlanKey()["Idempotency-Key"]
	before := s.effects(t)
	rest, status := s.rest(t, op, s.token, body, key)
	middle := s.effects(t)
	printed, exit, _ := s.cli(t, op, s.token, body, key)
	compareRow(t, op.ID, "ok", true, answer{"REST", rest, status, -1, middle.minus(before)},
		answer{"CLI", printed, -1, exit, s.effects(t).minus(middle)})
	data, err := json.Marshal(rest.Body)
	require(t, err)
	var plan server.ChangePlan
	require(t, json.Unmarshal(data, &plan))
	if plan.Spec.SubjectRef.Uid != server.UID(app) || plan.Status == nil || plan.Status.Risk != "destructive" {
		t.Errorf("앱 삭제 계획의 대상과 위험이 예상과 다름: %v, %+v", plan.Spec.SubjectRef, plan.Status)
	}
}

func (s *surfaces) seedUnusedApplication(t *testing.T, name string) work.ID {
	t.Helper()
	app := newFixtureID(t)
	_, err := s.admin.Exec(s.ctx, `INSERT INTO codename.applications
(org_id,project_id,environment_id,id,name,spec_digest,spec) VALUES($1,$2,$3,$4,$5,sha256('{}'),'{}')`,
		s.orgID(), s.ref.ProjectID, s.ref.EnvironmentID, app, name)
	require(t, err)
	return app
}

func (s *surfaces) compareVerificationTarget(t *testing.T, token string, session *mcpSession, op surfaceOp, body, param, replacement string) {
	t.Helper()
	initial := s.ids[param]
	s.ids[param] = replacement
	defer func() { s.ids[param] = initial }()
	s.compareVerification(t, token, session, op, body, "E-RES-001", "")
}

func (s *surfaces) compareVerification(t *testing.T, token string, session *mcpSession, op surfaceOp, body, code, condition string) {
	t.Helper()
	before := s.effects(t)
	rest, status := s.rest(t, op, token, body, "")
	afterREST := s.effects(t)
	printed, exit, _ := s.cli(t, op, token, body, "")
	afterCLI := s.effects(t)
	mcp := session.call(op.MCP.Name, s.toolArguments(t, op, body))
	afterMCP := s.effects(t)
	compareRow(t, op.ID, code, false,
		answer{"REST", rest, status, -1, afterREST.minus(before)},
		answer{"CLI", printed, -1, exit, afterCLI.minus(afterREST)},
		answer{"MCP", mcp, -1, -1, afterMCP.minus(afterCLI)})
	if code != "ok" {
		return
	}
	fields, _ := rest.Body.(map[string]any)
	if op.ID == "getRelease" {
		metadata, _ := fields["metadata"].(map[string]any)
		if metadata["uid"] != s.ids["releaseId"] {
			t.Errorf("릴리스 ID %v, 예상 %s", metadata["uid"], s.ids["releaseId"])
		}
		return
	}
	conditions, _ := fields["conditions"].([]any)
	var observed any
	if len(conditions) == 1 {
		first, _ := conditions[0].(map[string]any)
		observed = first["status"]
	}
	if observed != condition {
		t.Errorf("%s 검증 결과 %v, 예상 상태 %s", op.ID, conditions, condition)
	}
}

type verificationCluster struct{ failing *atomic.Bool }

func (fixture verificationCluster) VerifyCluster(context.Context, runtime.TargetRef) (runtime.CapabilitySet, error) {
	if fixture.failing.Load() {
		return runtime.CapabilitySet{}, errcode.RUN002
	}
	return runtime.CapabilitySet{}, nil
}
