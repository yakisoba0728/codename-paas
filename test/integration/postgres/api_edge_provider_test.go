//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/queue"
	"github.com/codename-dev/codename/internal/adapters/secrets"
	restclient "github.com/codename-dev/codename/internal/client/rest"
	"github.com/codename-dev/codename/internal/cp/bootstrap"
	"github.com/codename-dev/codename/internal/domain/identity"
	"github.com/codename-dev/codename/internal/domain/plans"
	client "github.com/codename-dev/codename/internal/gen/openapi/client"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/clock"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/codename-dev/codename/internal/transport/cpipc"
	"github.com/codename-dev/codename/internal/workcodec"
)

const (
	edgeProviderHTTPTimeout = 15 * time.Second
	fakeCFAccount           = "123456789012345678901234567890ab"
	fakeCFTokenID           = "00001111222233334444555566667777"
	fakeCFZoneID            = "11111111111111111111111111111111"
	fakeJoinKey             = "tskey-auth-synthetic-not-for-use"
	fakeTailnetAccessToken  = "synthetic-access"
	fakeTailnetClientSecret = "recorded-secret"
)

type edgeProviderFixture struct {
	apiFixture
	admin        *pgx.Conn
	apiStore     *postgres.Store
	worker       *postgres.Store
	identity     *postgres.IdentityStore
	install      work.ID
	key          secretvalue.Value
	storage      *secrets.StorageKeyring
	actor        model.TenantScope
	session      ports.HumanSession
	token        string
	cloudAccount work.ID
	tailAccount  work.ID
	group        work.ID
	node         work.ID
	target       work.ID
	recording    *edgeProviderRecording
	river        *queue.River
}

func TestPostgresEdgeProviderWork(t *testing.T) {
	ctx, dsn := testkit.Postgres(t)
	admin := connect(t, ctx, dsn)
	roles := provision(t, ctx, admin, dsn)
	root, err := filepath.Abs("../../..")
	require(t, err)
	run(t, ctx, os.Getenv("CN_TEST_GOOSE"), "-env", migrationEnv(t, roles["migrator"], "codename_migrator"),
		"-dir", filepath.Join(root, "db/migrations"), "-table", "codename_migrations.goose_db_version", "up")
	checkRegistry(t, ctx, admin)
	f := newEdgeProviderFixture(t, ctx, admin, roles)
	f.river = setUpEdgeRiver(t, f, roles["migrator"])
	t.Run("Route", f.checkRoutePlans)
	t.Run("Account", f.checkProviderAccountWork)
	t.Run("Tunnel", func(t *testing.T) { f.checkTunnelWork(t, roles) })
	t.Run("Tailnet", f.checkTailnetWork)
	t.Run("SpecInventory", f.checkSpecInventoryChange)
	t.Run("SpecRoutes", f.checkSpecRouteChanges)
}

func setUpEdgeRiver(t *testing.T, f *edgeProviderFixture, dsn string) *queue.River {
	t.Helper()
	config, err := pgxpool.ParseConfig(dsn)
	require(t, err)
	config.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, "SET ROLE codename_migrator")
		return err
	}
	migrator, err := pgxpool.NewWithConfig(f.ctx, config)
	require(t, err)
	defer migrator.Close()
	require(t, queue.Migrate(f.ctx, migrator))
	policy := strings.ReplaceAll(read(t, "../../../db/river-access.sql"), `:'INSTALLATION_ID'`, "'"+f.install.String()+"'")
	_, err = migrator.Exec(f.ctx, policy)
	require(t, err)
	river, err := queue.NewRiver(f.worker.QueuePool(), f.worker.DispatchBinder, queue.RiverConfig{IncludeProviders: true})
	require(t, err)
	return river
}

func newEdgeProviderFixture(t *testing.T, ctx context.Context, admin *pgx.Conn, roles map[string]string) *edgeProviderFixture {
	t.Helper()
	f := &edgeProviderFixture{admin: admin, install: newFixtureID(t), apiFixture: apiFixture{
		ctx: ctx, management: &http.Client{Timeout: edgeProviderHTTPTimeout}, password: rand.Text(),
	}}
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	require(t, err)
	address := listener.Addr().String()
	require(t, listener.Close())
	f.origin = "http://" + address
	f.exec(t, "INSERT INTO codename.installations(id,access_profile,isolation_profile,management_origin) VALUES($1,'local','standard',$2)",
		f.install.String(), f.origin)
	key := make([]byte, 32)
	rand.Read(key)
	defer clear(key)
	f.setupToken = provisionSetup(t, ctx, roles["recovery"], f.install, key)
	f.key = secretvalue.New(key)
	t.Cleanup(f.key.Destroy)
	f.apiStore, err = postgres.Open(ctx, roles["api"], postgres.API, 8)
	require(t, err)
	t.Cleanup(f.apiStore.Close)
	f.worker, err = postgres.OpenWorker(ctx, roles["worker"], f.install, 8, 10*time.Second)
	require(t, err)
	t.Cleanup(f.worker.Close)
	f.identity, err = postgres.NewIdentityStore(f.apiStore, f.install, f.key)
	require(t, err)
	identityService, err := identity.New(f.identity, clock.Real{}, id.Random{}, f.install, f.key)
	require(t, err)
	f.storage = edgeProviderKeys(t)
	f.recording = &edgeProviderRecording{fixture: f, remote: newFixtureID(t).String(), connectorID: newFixtureID(t).String(),
		origin: netip.MustParseAddr("10.0.0.42"), secret: make([]byte, 32)}
	routeObserver := func(_ context.Context, claim ports.HostClaim, token ports.PendingTXT, _ time.Time) error {
		if !f.recording.routeProof || !strings.HasSuffix(string(claim.Host), ".example.test") || token.Value != f.recording.txt {
			return errcode.ROUTE002
		}
		return nil
	}
	tail := bootstrap.TailnetWorker{Store: f.worker, Installation: f.install,
		TailnetWorkerDependencies: bootstrap.TailnetWorkerDependencies{Keys: f.storage}}
	principal, err := model.NewSubject(model.SubjectID(f.install), model.SubjectHuman)
	require(t, err)
	operator, err := model.NewInstallAction(f.install, principal, model.InstallBootstrap)
	require(t, err)
	socket := filepath.Join(t.TempDir(), "bootstrap.sock")
	require(t, os.Chmod(filepath.Dir(socket), 0o700))
	deps := bootstrap.IdentityAPIDependencies(identityService, f.identity, operator)
	apiCtx, cancel := context.WithCancel(ctx)
	api, err := bootstrap.StartReleaseAPI(apiCtx, bootstrap.APIConfig{
		ManagementAddress: address, ManagementOrigin: f.origin, BootstrapSocket: socket,
		AccessProfile: "local", IsolationProfile: "standard", TLSTermination: "local",
	}, deps, bootstrap.ReleaseDependencies{
		Store: f.apiStore, Identity: f.identity, Installation: f.install, CursorKey: work.Digest{1}, PlanKey: f.key, StepUp: identityService,
		Confirmation: identityService.ConsumeConfirmationInTx, RouteTXT: routeObserver, TailnetRedeemer: tail.Redeem,
	})
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); require(t, api.Wait()) })
	setup := secretvalue.New([]byte(f.setupToken))
	t.Cleanup(setup.Destroy)
	local, closeLocal, err := restclient.New(restclient.Options{Server: "unix://" + socket, Credential: setup})
	require(t, err)
	t.Cleanup(closeLocal)
	transport, ok := local.ClientInterface.(*client.Client)
	if !ok {
		t.Fatal("bootstrap client did not expose the generated transport")
	}
	f.local = &http.Client{Transport: supplyBootstrapTransport{transport.Client}, Timeout: edgeProviderHTTPTimeout}
	f.waitReady(t)
	f.bootstrap(t)
	require(t, admin.QueryRow(ctx, "SELECT org_id::text FROM codename.installation_owners WHERE installation_id=$1",
		f.install.String()).Scan((*stringID)(&f.org)))
	var challenge server.MFAChallenge
	f.call(t, false, "POST", "/api/v1/auth/login", "", map[string]string{"account": apiAccount, "password": f.password}, 200, &challenge)
	var session server.SessionIssued
	f.call(t, false, "POST", "/api/v1/auth/login/verify", "",
		map[string]string{"challengeToken": challenge.ChallengeToken, "totp": f.code(f.step)}, 200, &session)
	f.token = session.SessionToken
	f.exec(t, "UPDATE codename.installations SET issuance_locked=false WHERE id=$1", f.install.String())
	raw := secretvalue.New([]byte(f.token))
	defer raw.Destroy()
	f.session, err = identityService.AuthenticateSession(ctx, raw)
	require(t, err)
	subject, err := model.NewSubject(f.session.Subject, model.SubjectHuman)
	require(t, err)
	f.actor, err = model.NewTenantScope(subject, work.ScopeOrganization, model.ScopeRef{InstallationID: f.install, OrganizationID: f.org})
	require(t, err)
	f.cloudAccount = f.seedProvider(t, "cloudflare", fakeCFAccount, "recorded-cloudflare-token")
	f.tailAccount = f.seedProvider(t, "tailscale", "recorded.example.test", `{"clientId":"recorded-client","clientSecret":"`+fakeTailnetClientSecret+`"}`)
	f.exec(t, "INSERT INTO codename.provider_tailnet_tags(org_id,account_id,tag) VALUES($1,$2,'tag:codename-server')", f.org.String(), f.tailAccount.String())
	f.node, f.group, f.target = newFixtureID(t), newFixtureID(t), newFixtureID(t)
	f.exec(t, "INSERT INTO codename.servers(org_id,id,name,roles,network_provider,private_address) VALUES($1,$2,'test-docker-edge','{edge,workload}','byo','10.0.0.42')",
		f.org.String(), f.node.String())
	f.exec(t, "INSERT INTO codename.targets(org_id,id,runtime,server_id) VALUES($1,$2,'docker',$3)", f.org.String(), f.target.String(), f.node.String())
	f.exec(t, "INSERT INTO codename.placement_groups(org_id,id,name,runtime,edge_server_id) VALUES($1,$2,'test-docker-edge','docker',$3)", f.org.String(), f.group.String(), f.node.String())
	f.exec(t, "INSERT INTO codename.placement_group_targets(org_id,group_id,target_id,runtime) VALUES($1,$2,$3,'docker')", f.org.String(), f.group.String(), f.target.String())
	return f
}

func edgeProviderKeys(t *testing.T) *secrets.StorageKeyring {
	t.Helper()
	public, private, err := secrets.GenerateMasterKey()
	require(t, err)
	defer private.Destroy()
	recipients := map[ports.SecretPurpose]string{}
	wrapped := map[ports.SecretPurpose][]secrets.Ciphertext{}
	for _, purpose := range []ports.SecretPurpose{"provider-cloudflare", "connector", "provider-tailscale", "tailnet-join"} {
		recipient, key, err := secrets.GenerateStorageKey(public, purpose)
		require(t, err)
		recipients[purpose], wrapped[purpose] = recipient, []secrets.Ciphertext{key}
	}
	ring, err := secrets.NewPublicKeyring(recipients)
	require(t, err)
	ring, err = ring.Unlock(private, wrapped)
	require(t, err)
	return ring
}

func (f *edgeProviderFixture) seedProvider(t *testing.T, kind, name, value string) work.ID {
	t.Helper()
	account, secret, version := newFixtureID(t), newFixtureID(t), newFixtureID(t)
	purpose := ports.SecretPurpose("provider-" + kind)
	f.exec(t, "INSERT INTO codename.secret_refs(org_id,id,secret_key,delivery_mode) VALUES($1,$2,$3,'file')",
		f.org.String(), secret.String(), "RECORDED_"+strings.ToUpper(kind))
	f.exec(t, "INSERT INTO codename.secret_versions(org_id,secret_id,id,version_no,purpose) VALUES($1,$2,$3,1,$4)",
		f.org.String(), secret.String(), version.String(), string(purpose))
	raw := secretvalue.New([]byte(value))
	defer raw.Destroy()
	sealed, err := secrets.SealApprovedVersionStage(f.storage, f.key, ports.SecretStageIntent{
		Plan:    ports.ChangePlan{Scope: f.actor.Ref(), Subject: f.actor.Subject().ID(), ExpiresAt: time.Now().Add(time.Minute)},
		Version: ports.SecretVersionRef{SecretID: secret, VersionID: version, Purpose: purpose},
	}, raw)
	require(t, err)
	f.exec(t, "INSERT INTO codename.secret_payloads(org_id,version_id,key_id,ciphertext,purpose) VALUES($1,$2,$3,$4,$5)",
		f.org.String(), version.String(), sealed.Payload.KeyID, sealed.Payload.Data, string(purpose))
	f.exec(t, "INSERT INTO codename.provider_accounts(org_id,id,name,provider_type,provider_account_id,credential_version_id,active,scope_verified_at) VALUES($1,$2,$3,$4,$5,$6,true,now())",
		f.org.String(), account.String(), "recorded-"+kind, kind, name, version.String())
	return account
}

func (f *edgeProviderFixture) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	_, err := f.admin.Exec(f.ctx, sql, args...)
	require(t, err)
}

func (f *edgeProviderFixture) orgPath() string { return "/api/v1/organizations/" + f.org.String() }

func (f *edgeProviderFixture) plan(t *testing.T, target string, input any, status int) server.ChangePlan {
	t.Helper()
	var plan server.ChangePlan
	f.callHeaders(t, false, "POST", target, f.token, input, map[string]string{"Idempotency-Key": rand.Text()}, status, &plan)
	return plan
}

func (f *edgeProviderFixture) apply(t *testing.T, plan server.ChangePlan, status int) server.Operation {
	t.Helper()
	var op server.Operation
	var output any
	if status == 202 {
		output = &op
	}
	f.callHeaders(t, false, "POST", "/api/v1/change-plans/"+plan.Metadata.Uid.String()+"/apply", f.token, map[string]any{},
		map[string]string{"If-Match": `"` + plan.Status.Digest + `"`, "Idempotency-Key": rand.Text()}, status, output)
	return op
}

func (f *edgeProviderFixture) notice(t *testing.T, op model.OperationID) ports.DispatchNotice {
	t.Helper()
	var record work.ID
	var trust int64
	require(t, f.admin.QueryRow(f.ctx, "SELECT id::text,trust_generation::bigint FROM codename.outbox WHERE org_id=$1 AND operation_id=$2",
		f.org.String(), work.ID(op).String()).Scan((*stringID)(&record), &trust))
	return ports.DispatchNotice{DispatchRef: ports.DispatchRef{OrganizationID: f.org, OutboxID: record},
		OperationID: op, TrustGeneration: work.Generation(trust), Step: 1}
}

func (f *edgeProviderFixture) publishNotice(t *testing.T, notice ports.DispatchNotice) {
	t.Helper()
	require(t, f.river.Dispatch(f.ctx, notice.DispatchRef))
	require(t, f.river.Dispatch(f.ctx, notice.DispatchRef))
	var scheduled int
	require(t, f.admin.QueryRow(f.ctx, `SELECT count(*) FROM codename_queue.river_job
		WHERE kind='operation.step' AND args->>'org_id'=$1 AND args->>'outbox_id'=$2
		  AND args->>'operation_id'=$3 AND args->>'step_no'=$4 AND state='available'`,
		notice.OrganizationID.String(), notice.OutboxID.String(), work.ID(notice.OperationID).String(), "1").Scan(&scheduled))
	if scheduled != 1 {
		t.Fatalf("River stored %d jobs for the approved operation step", scheduled)
	}
}

func (f *edgeProviderFixture) routeFixture(t *testing.T, name string) (string, work.ID) {
	t.Helper()
	project, env, app, service := newFixtureID(t), newFixtureID(t), newFixtureID(t), newFixtureID(t)
	org := f.org.String()
	f.exec(t, "INSERT INTO codename.projects(org_id,id,name) VALUES($1,$2,$3)", org, project.String(), name)
	f.exec(t, "INSERT INTO codename.environments(org_id,project_id,id,name) VALUES($1,$2,$3,'route-environment')", org, project.String(), env.String())
	f.exec(t, "INSERT INTO codename.placement_group_grants VALUES($1,$2,$3,$4)", org, project.String(), env.String(), f.group.String())
	f.exec(t, "INSERT INTO codename.applications(org_id,project_id,environment_id,id,name,spec_digest,spec) VALUES($1,$2,$3,$4,'route-app',sha256('{}'::bytea),'{}')",
		org, project.String(), env.String(), app.String())
	f.exec(t, `INSERT INTO codename.services(org_id,project_id,environment_id,application_id,id,name,availability,spec)
		VALUES($1,$2,$3,$4,$5,'web','replicated','{"ports":[{"name":"http","port":8080,"protocol":"http"},{"name":"admin","port":8081,"protocol":"http"}]}')`,
		org, project.String(), env.String(), app.String(), service.String())
	placement, reserve := newFixtureID(t), newFixtureID(t)
	f.exec(t, `INSERT INTO codename.placements(org_id,project_id,environment_id,application_id,id,service_id,group_id,name,desired_replicas)
		VALUES($1,$2,$3,$4,$5,$6,$7,'web',1)`, org, project.String(), env.String(), app.String(), placement.String(), service.String(), f.group.String())
	f.exec(t, "INSERT INTO codename.runtime_reservations(org_id,target_id,id,cpu_millicores,memory_bytes) VALUES($1,$2,$3,100,4096)",
		org, f.target.String(), reserve.String())
	f.exec(t, `INSERT INTO codename.assignments(org_id,project_id,environment_id,application_id,id,placement_id,group_id,slot,server_id,target_id,reservation_id)
		VALUES($1,$2,$3,$4,$5,$6,$7,1,$8,$9,$10)`,
		org, project.String(), env.String(), app.String(), newFixtureID(t).String(), placement.String(), f.group.String(),
		f.node.String(), f.target.String(), reserve.String())
	return f.orgPath() + "/projects/" + project.String() + "/environments/" + env.String(), app
}

func (f *edgeProviderFixture) routeSpec(name string, app work.ID) map[string]any {
	return map[string]any{
		"host": name + ".example.test", "applicationRef": app.String(), "service": "web", "port": "http",
		"exposure": map[string]string{"mode": "edge"}, "dns": map[string]string{"mode": "manual"},
		"routing": map[string]any{"mode": "single", "groupRefs": []string{f.group.String()}},
	}
}

func (f *edgeProviderFixture) checkRoutePlans(t *testing.T) {
	env, app := f.routeFixture(t, "route-project")
	org, path := f.org.String(), env+"/routes"
	input := map[string]any{"name": "verified-route", "baseGeneration": 0, "spec": f.routeSpec("verified-route", app)}
	f.callHeaders(t, false, "POST", path+"/plan", "", input, map[string]string{"Idempotency-Key": rand.Text()}, 401, nil)
	f.callHeaders(t, false, "POST", path+"/plan", f.token,
		map[string]any{"name": "bad-route", "baseGeneration": -1, "spec": f.routeSpec("bad-route", app)},
		map[string]string{"Idempotency-Key": rand.Text()}, 422, nil)
	first, second := f.plan(t, path+"/plan", input, 201), f.plan(t, path+"/plan", input, 201)
	ownership := first.Status.OwnershipChallenge
	if ownership == nil || second.Status.OwnershipChallenge == nil || *ownership != *second.Status.OwnershipChallenge ||
		ownership.TxtName != "_codename-verify.verified-route.example.test" {
		t.Fatal("route challenges must be scoped and reused")
	}
	resource := path + "/" + first.Spec.SubjectRef.Uid.String()
	t.Run("OwnershipChallenge", func(t *testing.T) {
		var draft server.Route
		f.call(t, false, "GET", resource, f.token, nil, 200, &draft)
		if draft.Status == nil || draft.Status.Phase != server.CommonPhasePending ||
			draft.Status.OwnershipChallenge == nil || *draft.Status.OwnershipChallenge != *ownership {
			t.Fatal("첫 수동 DNS 결속 대기 라우트에 현재 소유 증명이 없습니다")
		}
	})
	f.recording.txt = ownership.TxtValue
	f.apply(t, first, 422)
	f.recording.routeProof = true
	op := f.apply(t, first, 202)
	f.publishNotice(t, f.notice(t, model.OperationID(op.Metadata.Uid)))
	f.checkRouteExecution(t, first, 1, false)
	var route server.Route
	f.call(t, false, "GET", resource, f.token, nil, 200, &route)
	if route.Status.OwnershipChallenge != nil {
		t.Fatal("결속을 마친 라우트에 소비한 소유 증명이 남았습니다")
	}
	remove := f.plan(t, resource+"/delete/plan", map[string]int{"baseGeneration": 1}, 201)
	deleted := f.apply(t, remove, 202)
	deletionNotice := f.notice(t, model.OperationID(deleted.Metadata.Uid))
	f.publishNotice(t, deletionNotice)
	f.checkRouteExecution(t, remove, 2, true)
	var pending string
	require(t, f.admin.QueryRow(f.ctx, "SELECT pending_change FROM codename.routes WHERE org_id=$1 AND id=$2",
		org, first.Spec.SubjectRef.Uid.String()).Scan(&pending))
	if pending != "delete" {
		t.Fatal("route deletion should be staged for River")
	}
	f.call(t, false, "GET", resource, f.token, nil, 200, &route)
	if route.Status.PendingChange == nil || *route.Status.PendingChange != "delete" ||
		route.Status.PendingOperationRef == nil || *route.Status.PendingOperationRef != deleted.Metadata.Uid ||
		route.Status.PendingExposure != nil || route.Status.OwnershipChallenge != nil {
		t.Fatal("staged route deletion missing from route status")
	}
	f.checkRouteWaitRelease(t, resource, deletionNotice)
	replacement := f.plan(t, resource+"/delete/plan", map[string]int{"baseGeneration": 2}, 201)
	replacementOp := f.apply(t, replacement, 202)
	replacementNotice := f.notice(t, model.OperationID(replacementOp.Metadata.Uid))
	f.publishNotice(t, replacementNotice)
	f.checkInFlightRouteWait(t, resource, replacementNotice)
}

func (f *edgeProviderFixture) checkInFlightRouteWait(t *testing.T, resource string, notice ports.DispatchNotice) {
	t.Helper()
	operation := work.ID(notice.OperationID)
	org := notice.OrganizationID.String()
	f.exec(t, `INSERT INTO codename.operation_steps (org_id,operation_id,step_no,work_digest,completed_at)
		VALUES ($1,$2,$3,sha256('route-effect'::bytea),now())
		ON CONFLICT (org_id,operation_id,step_no) DO UPDATE SET completed_at=excluded.completed_at`, org, operation.String(), notice.Step)
	f.exec(t, "UPDATE codename.operations SET executor_wait_count=8 WHERE org_id=$1 AND id=$2", org, operation.String())
	delay, err := f.worker.RecordExecutorWait(f.ctx, notice)
	require(t, err)
	if delay != 0 || f.operationState(t, notice.OperationID) != "Held/result-unknown" {
		t.Fatal("실행 이력이 있는 라우트 작업이 확인 대기로 전환되지 않았습니다")
	}
	if f.routePending(t, resource) != operation {
		t.Fatal("실행 이력이 있는 라우트의 대기 변경이 해제됐습니다")
	}
	// Even a worker that rewrites the operation as failed and unstarted cannot have
	// the API drop the binding: the API reads the step history itself.
	f.exec(t, `UPDATE codename.operations SET phase='Failed',reason=NULL,failure_class='platform_executor_unavailable',finished_at=now()
		WHERE org_id=$1 AND id=$2`, org, operation.String())
	require(t, f.apiStore.ReleaseRouteWait(f.ctx, f.install, notice.OrganizationID, notice.OperationID))
	if f.routePending(t, resource) != operation || f.routeWaitAudits(t, operation) != 0 {
		t.Fatal("단계 이력이 있는 연산의 라우트 대기 변경을 api가 해제했습니다")
	}
}

func (f *edgeProviderFixture) routePending(t *testing.T, resource string) work.ID {
	t.Helper()
	var route server.Route
	f.call(t, false, "GET", resource, f.token, nil, 200, &route)
	if route.Status.PendingOperationRef == nil {
		if route.Status.PendingChange != nil || route.Status.PendingExposure != nil {
			t.Fatal("대기 연산이 없는 라우트에 대기 변경이 남았습니다")
		}
		return work.ID{}
	}
	return work.ID(*route.Status.PendingOperationRef)
}

func (f *edgeProviderFixture) routeWaitAudits(t *testing.T, operation work.ID) int {
	t.Helper()
	var count int
	require(t, f.admin.QueryRow(f.ctx, `SELECT count(*) FROM codename.audit_events
		WHERE org_id=$1 AND operation_id=$2 AND action='route.wait-released' AND result='allowed'`,
		f.org.String(), operation.String()).Scan(&count))
	return count
}

// checkRouteWaitRelease covers RESTC-002: the worker cannot write the approval
// binding, and only the API releases it after its own check of the operation.
func (f *edgeProviderFixture) checkRouteWaitRelease(t *testing.T, resource string, notice ports.DispatchNotice) {
	t.Helper()
	operation := work.ID(notice.OperationID)
	var writable bool
	require(t, f.admin.QueryRow(f.ctx, `SELECT bool_or(has_column_privilege('codename_worker','codename.routes',c,'UPDATE'))
		FROM unnest(ARRAY['pending_operation_id','pending_change','pending_exposure_mode','pending_tunnel_id','pending_account_id','updated_at']) c`).Scan(&writable))
	if writable {
		t.Fatal("worker가 api의 라우트 승인 결속 열을 쓸 수 있습니다")
	}
	release := func() {
		t.Helper()
		require(t, f.apiStore.ReleaseRouteWait(f.ctx, f.install, notice.OrganizationID, notice.OperationID))
	}
	release()
	if f.routePending(t, resource) != operation {
		t.Fatal("아직 실행할 수 있는 연산의 라우트 승인 결속을 api가 해제했습니다")
	}
	f.checkExecutorWait(t, notice)
	if f.routePending(t, resource) != operation {
		t.Fatal("worker의 대기 소진만으로 라우트의 승인 결속이 지워졌습니다")
	}
	other := newFixtureID(t)
	require(t, f.apiStore.ReleaseRouteWait(f.ctx, f.install, notice.OrganizationID, model.OperationID(other)))
	if f.routePending(t, resource) != operation {
		t.Fatal("다른 연산의 해제 요청이 라우트의 승인 결속을 지웠습니다")
	}
	if err := f.worker.ReleaseRouteWait(f.ctx, f.install, notice.OrganizationID, notice.OperationID); !errors.Is(err, errcode.ROUTE002) {
		t.Fatalf("worker 역할이 라우트 대기 해제를 실행했습니다: %v", err)
	}
	const classify = "UPDATE codename.operations SET failure_class=$3 WHERE org_id=$1 AND id=$2"
	f.exec(t, classify, notice.OrganizationID.String(), operation.String(), model.FailureProviderUnavailable)
	release()
	f.exec(t, classify, notice.OrganizationID.String(), operation.String(), model.FailureExecutorUnavailable)
	if f.routePending(t, resource) != operation {
		t.Fatal("실행기 부재가 아닌 사유로 실패한 연산의 라우트 승인 결속을 api가 해제했습니다")
	}
	release()
	release()
	if f.routePending(t, resource) != (work.ID{}) || f.routeWaitAudits(t, operation) != 1 {
		t.Fatal("시작하지 못하고 실패한 연산의 라우트 대기 변경을 api가 한 번 해제하고 감사하지 않았습니다")
	}
}

func (f *edgeProviderFixture) checkExecutorWait(t *testing.T, notice ports.DispatchNotice) {
	t.Helper()
	op := work.ID(notice.OperationID).String()
	for attempt, minutes := range []time.Duration{1, 2, 4, 8, 15, 15, 15, 15, 0} {
		delay, err := f.worker.RecordExecutorWait(f.ctx, notice)
		require(t, err)
		if delay != minutes*time.Minute {
			t.Fatalf("실행기 대기 %d회의 시간은 %v입니다", attempt+1, delay)
		}
		if attempt == 0 {
			remaining, err := f.worker.RecordExecutorWait(f.ctx, notice)
			require(t, err)
			if remaining <= 0 || remaining > delay {
				t.Fatalf("중복 전달이 실행기 대기를 다시 예약했습니다: %v", remaining)
			}
		}
		wantPhase, wantCount := "RetryWait", attempt+1
		if delay == 0 {
			wantPhase, wantCount = "Failed", attempt
		}
		var phase, class string
		var retry bool
		var count int
		require(t, f.admin.QueryRow(f.ctx, `SELECT phase, failure_class, retry_at IS NOT NULL, executor_wait_count FROM codename.operations
			WHERE org_id=$1 AND id=$2`, notice.OrganizationID.String(), op).Scan(&phase, &class, &retry, &count))
		if phase != wantPhase || class != "platform_executor_unavailable" || retry != (delay > 0) || count != wantCount {
			t.Errorf("executor wait has incorrect durable phase or reason: %s/%s, retry %t", phase, class, retry)
		}
		if attempt == 0 || delay == 0 {
			f.checkOperationFailure(t, notice.OperationID, "platform_executor_unavailable", "ExecutorAvailable", "ExecutorUnavailable")
		}
		if delay > 0 {
			f.exec(t, "UPDATE codename.operations SET retry_at=now() WHERE org_id=$1 AND id=$2", notice.OrganizationID.String(), op)
		}
	}
}

func (f *edgeProviderFixture) checkOperationFailure(t *testing.T, operation model.OperationID, class, condition, reason string) {
	t.Helper()
	var view server.Operation
	f.call(t, false, "GET", "/api/v1/operations/"+work.ID(operation).String(), f.token, nil, 200, &view)
	if view.Status == nil || view.Status.FailureClass == nil || *view.Status.FailureClass != class {
		t.Errorf("공개 연산 응답의 실패 분류가 %s와 다릅니다", class)
	}
	if view.Status == nil || !slices.ContainsFunc(view.Status.Conditions, func(got server.Condition) bool {
		return got.Type == condition && got.Status == server.ConditionStatusFalse && got.Reason == reason
	}) {
		t.Errorf("공개 연산 응답에 %s=False 조건이 없습니다", condition)
	}
}

func (f *edgeProviderFixture) checkRouteExecution(t *testing.T, plan server.ChangePlan, generation int64, removal bool) {
	t.Helper()
	var encoded []byte
	var got int64
	require(t, f.admin.QueryRow(f.ctx, `SELECT (typed_input->'routeExecution'->>'generation')::bigint,
		decode(typed_input->'routeExecution'->>'canonicalInput','base64') FROM codename.change_plans WHERE org_id=$1 AND id=$2`,
		f.org.String(), plan.Metadata.Uid.String()).Scan(&got, &encoded))
	wire, err := workcodec.DecodeEnvelopeInput(encoded)
	require(t, err)
	action := wire.GetApplyRoute()
	if action == nil || action.GetRouteId() != plan.Spec.SubjectRef.Uid.String() || action.GetGroupId() != f.group.String() ||
		action.GetRemove() != removal || got != generation {
		t.Fatal("queued edge input did not match the approved route")
	}
	backends := action.GetBackends()
	if removal && len(backends) != 0 || !removal && (len(backends) != 1 || backends[0].PrivateAddress != "10.0.0.42" || backends[0].Port != 8080) {
		t.Fatal("queued edge input did not bind expected backends")
	}
}

type accountVerificationCase struct {
	name                     string
	response                 int
	phase, condition, reason string
	spec                     server.ProviderAccountSpec
	loseActivationResponse   bool
	exhaustRetries           bool
}

func (f *edgeProviderFixture) checkProviderAccountWork(t *testing.T) {
	cloud := server.ProviderAccountSpec{Type: "cloudflare", AccountId: fakeCFAccount, CredentialRef: f.providerCredential(t, f.cloudAccount)}
	for _, check := range []accountVerificationCase{
		{name: "verified", phase: "Succeeded", condition: "True", reason: "ScopeVerified", spec: cloud, loseActivationResponse: true},
		{name: "rejected", response: 403, phase: "Failed", condition: "False", reason: "ScopeUnverified", spec: cloud},
		{name: "unavailable", response: 503, phase: "Succeeded", condition: "True", reason: "ScopeVerified", spec: cloud},
		{name: "rate-limited", response: 429, phase: "Succeeded", condition: "True", reason: "ScopeVerified", spec: cloud},
		{name: "retry-exhausted", response: 503, phase: "Failed", condition: "Unknown", reason: "ScopePending", spec: cloud, exhaustRetries: true},
		{name: "tailscale", phase: "Succeeded", condition: "True", reason: "ScopeVerified", spec: server.ProviderAccountSpec{
			Type: "tailscale", AccountId: "recorded.example.test", CredentialRef: f.providerCredential(t, f.tailAccount),
			AllowedTags: new([]server.ProviderAccountSpecAllowedTags{"tag:codename-server"}),
		}},
		{name: "managed-dns", phase: "Succeeded", condition: "True", reason: "ScopeVerified", spec: server.ProviderAccountSpec{
			Type: "cloudflare", AccountId: fakeCFAccount, CredentialRef: cloud.CredentialRef, ZoneRefs: new([]string{fakeCFZoneID}),
		}},
	} {
		t.Run(check.name, func(t *testing.T) {
			f.recording.accountReply = check.response
			f.recording.verifyZone = check.spec.ZoneRefs != nil
			defer func() { f.recording.accountReply = 0; f.recording.verifyZone = false }()
			f.verifyNewAccount(t, check)
		})
	}
}

func (f *edgeProviderFixture) providerCredential(t *testing.T, account ports.ID) server.UID {
	t.Helper()
	var credential work.ID
	require(t, f.admin.QueryRow(f.ctx, `SELECT credential_version_id::text FROM codename.provider_accounts
        WHERE org_id=$1 AND id=$2`, f.org.String(), account.String()).Scan((*stringID)(&credential)))
	return server.UID(credential)
}

func (f *edgeProviderFixture) verifyNewAccount(t *testing.T, check accountVerificationCase) {
	t.Helper()
	intake := postgres.ProviderIntake{Store: f.apiStore, Installation: f.install}
	worker := bootstrap.ProviderAccountWorker{Store: f.worker, Installation: f.install, Holder: newFixtureID(t), Keys: f.storage, Egress: f.recording,
		Activate: func(ctx context.Context, step ports.ApprovedStepRef, evidence ports.ProviderAccountEvidence) error {
			err := intake.ActivateProviderAccount(ctx, step, evidence)
			if err != nil {
				for cause := err; cause != nil; cause = errors.Unwrap(cause) {
					t.Logf("activation: %T %v", cause, cause)
				}
				return err
			}
			if check.loseActivationResponse {
				return errors.New("recorded API activation response was lost after commit")
			}
			return nil
		}}
	path := f.orgPath() + "/provider-accounts"
	plan := f.plan(t, path+"/connect/plan", server.ProviderAccountPlan{
		Name: "verify-" + check.name, BaseGeneration: 0, Spec: check.spec,
	}, 201)
	op := f.apply(t, plan, 202)
	opID := model.OperationID(op.Metadata.Uid)
	n := f.notice(t, opID)
	f.publishNotice(t, n)
	resource := path + "/" + plan.Spec.SubjectRef.Uid.String()
	var account server.ProviderAccount
	f.call(t, false, "GET", resource, f.token, nil, 200, &account)
	if op.Status.Phase != "Queued" || account.Status.Phase != "Pending" {
		t.Fatalf("account should await provider verification, operation %s account %s", op.Status.Phase, account.Status.Phase)
	}
	if check.response == 503 || check.response == 429 {
		err := worker.Handle(f.ctx, n)
		var delayed interface{ RetryAfter() time.Duration }
		if !errors.As(err, &delayed) || delayed.RetryAfter() != 7*time.Second {
			t.Fatalf("transient verification must be retried, got %v", err)
		}
		if check.exhaustRetries {
			for range 3 {
				if err := worker.Handle(f.ctx, n); !errors.As(err, &delayed) {
					t.Fatalf("account check exhausted its retry budget too early: %v", err)
				}
			}
		} else {
			f.recording.accountReply = 0
		}
	}
	require(t, worker.Handle(f.ctx, n))
	calls := len(f.recording.calls)
	require(t, worker.Handle(f.ctx, n))
	state := f.operationState(t, opID)
	phase, _, _ := strings.Cut(state, "/")
	if len(f.recording.calls) != calls || phase != check.phase {
		t.Fatalf("expected one %s verification, operation %s", check.name, state)
	}
	var verification server.Verification
	f.call(t, false, "POST", resource+"/verify", f.token, map[string]any{}, 200, &verification)
	if len(verification.Conditions) != 1 || string(verification.Conditions[0].Status) != check.condition || verification.Conditions[0].Reason != check.reason {
		t.Fatalf("expected %s provider scope condition, got %+v", check.name, verification.Conditions)
	}
	if check.exhaustRetries {
		f.checkOperationFailure(t, opID, "external_provider_unavailable", "ProviderAvailable", "ProviderUnavailable")
	}
}

func (f *edgeProviderFixture) checkTunnelWork(t *testing.T, roles map[string]string) {
	signing := f.connectorSigning(t, roles)
	f.recording.onConnector = func(step ports.ApprovedStepRef) {
		signing.signApproved(t, step, runtime.OutcomeObserved)
		f.recording.onConnector = nil
	}
	intake := postgres.ProviderIntake{Store: f.apiStore, Installation: f.install, ActiveKey: f.storage.CheckIssuedKey}
	worker := bootstrap.TunnelWorker{Store: f.worker, Installation: f.install, Holder: newFixtureID(t), TunnelWorkerDependencies: bootstrap.TunnelWorkerDependencies{
		Keys: f.storage, Egress: f.recording, Materials: intake, Finalizer: intake, Connectors: f.recording,
	}}
	path := f.orgPath() + "/tunnels"
	connect := f.plan(t, path+"/connect/plan", map[string]any{"name": "simulated-tunnel", "baseGeneration": 0,
		"spec": map[string]string{"groupRef": f.group.String(), "providerAccountRef": f.cloudAccount.String()}}, 201)
	op := f.apply(t, connect, 202)
	n := f.notice(t, model.OperationID(op.Metadata.Uid))
	waiting := worker
	waiting.Connectors = nil
	var unavailable interface{ ExecutorUnavailable() bool }
	if err := waiting.Handle(f.ctx, n); !errors.As(err, &unavailable) || !unavailable.ExecutorUnavailable() {
		t.Fatalf("커넥터가 없는 작업을 실행기 대기로 분류하지 않았습니다: %v", err)
	}
	delay, err := f.worker.RecordExecutorWait(f.ctx, n)
	require(t, err)
	if delay != time.Minute {
		t.Fatalf("첫 커넥터 실행기 대기의 간격은 %v입니다", delay)
	}
	f.exec(t, "UPDATE codename.operations SET retry_at=now() WHERE org_id=$1 AND id=$2", f.org.String(), op.Metadata.Uid.String())
	f.recording.beforeCreate = func() { f.worker.QueuePool().Reset() }
	err = worker.Handle(f.ctx, n)
	f.recording.beforeCreate = nil
	if !errors.Is(err, ports.ProviderSendBlocked{}) || f.recording.cfCreate != 0 {
		t.Fatalf("unattempted tunnel creation was not blocked: %v", err)
	}
	var cleared bool
	require(t, f.admin.QueryRow(f.ctx, `SELECT provider_attempt IS NULL AND lease_holder IS NULL
		FROM codename.operation_steps WHERE org_id=$1 AND operation_id=$2 AND step_no=1`,
		f.org.String(), work.ID(op.Metadata.Uid).String()).Scan(&cleared))
	if !cleared {
		t.Fatal("blocked tunnel creation retained the unsent attempt")
	}
	require(t, worker.Handle(f.ctx, n))
	require(t, worker.Handle(f.ctx, n))
	resource := path + "/" + connect.Spec.SubjectRef.Uid.String()
	var tunnel server.Tunnel
	f.call(t, false, "GET", resource, f.token, nil, 200, &tunnel)
	if tunnel.Status.Phase != "Connected" || f.recording.cfCreate != 1 {
		t.Fatalf("approved tunnel did not connect exactly once (tunnel %s, operation %s, calls %v)", tunnel.Status.Phase, f.operationState(t, model.OperationID(op.Metadata.Uid)), f.recording.calls)
	}
	signing.signReconnect(t)
	signing.checkSignerAuthority(t)
	rotate := f.plan(t, resource+"/rotate/plan", map[string]any{"baseGeneration": 1, "compromised": true}, 201)
	rotated := f.apply(t, rotate, 202)
	signing.refuseReconnectDuringOperation(t)
	n = f.notice(t, model.OperationID(rotated.Metadata.Uid))
	f.recording.onConnector = func(step ports.ApprovedStepRef) {
		signing.refuseForgedStep(t, step)
		f.recording.onConnector = nil
	}
	intakeProbe := &rotationIntake{ProviderMaterialIntake: intake, loseBeforeCommit: true, loseAfterCommit: true}
	// Until the API attaches the version it derived from this rotation's plan, the
	// tunnel still names the previous token: no connector delivery may be claimed.
	intakeProbe.beforeFirst = func(step ports.ApprovedStepRef) {
		if _, err := f.worker.TunnelConnectorClaim(f.ctx, step.Fence, 2); !errors.Is(err, errcode.TUN001) {
			t.Errorf("승인된 버전이 붙기 전의 회전에 이전 토큰 전달을 청구했습니다: %v", err)
		}
	}
	worker.Materials = intakeProbe
	var delayed interface{ RetryAfter() time.Duration }
	opID := work.ID(rotated.Metadata.Uid)
	f.recording.onRotate = func() {
		var started time.Time
		var approvedAttempt, leaseAttempt int
		require(t, f.admin.QueryRow(f.ctx, `SELECT provider_attempt_started_at, provider_attempt, attempt
			FROM codename.operation_steps WHERE org_id=$1 AND operation_id=$2 AND step_no=1`,
			f.org.String(), opID.String()).Scan(&started, &approvedAttempt, &leaseAttempt))
		if started.IsZero() || approvedAttempt != leaseAttempt {
			t.Fatal("Cloudflare PATCH was sent before the approval committed")
		}
	}
	defer func() { f.recording.onRotate = nil }()
	if err := worker.Handle(f.ctx, n); !errors.As(err, &delayed) || delayed.RetryAfter() < 25*time.Second || f.recording.cfRotate != 1 {
		t.Fatalf("lost rotation issuance must back off: %v", err)
	}
	lost := f.recording.secret
	defer clear(lost)
	if err := worker.Handle(f.ctx, n); !errors.As(err, &delayed) || f.recording.cfRotate != 1 {
		t.Fatalf("rotation ran during durable backoff: %v", err)
	}
	f.makeRotationRetryReady(t, opID)
	if err := worker.Handle(f.ctx, n); !errors.As(err, &delayed) || delayed.RetryAfter() < 55*time.Second {
		t.Fatalf("lost commit acknowledgement must be reconciled after increased backoff: %v", err)
	}
	f.makeRotationRetryReady(t, opID)
	require(t, worker.Handle(f.ctx, n))
	require(t, worker.Handle(f.ctx, n))
	if intakeProbe.accepted != 1 || bytes.Equal(lost, f.recording.secret) {
		t.Fatal("replacement rotation left the lost token valid")
	}
	f.call(t, false, "GET", resource, f.token, nil, 200, &tunnel)
	if tunnel.Status.Phase != "Connected" || tunnel.Metadata.Generation != 2 || f.recording.cfRotate != 2 || f.recording.onConnector != nil {
		t.Fatal("tunnel rotation was not reconciled")
	}
	f.checkLostRotationWait(t, signing, worker, intake, resource)
	remove := f.plan(t, resource+"/delete/plan", map[string]int{"baseGeneration": 3}, 201)
	deleted := f.apply(t, remove, 202)
	n = f.notice(t, model.OperationID(deleted.Metadata.Uid))
	require(t, worker.Handle(f.ctx, n))
	require(t, worker.Handle(f.ctx, n))
	f.call(t, false, "GET", resource, f.token, nil, 404, nil)
	if f.recording.cfDelete != 1 {
		t.Fatal("tunnel deletion did not happen exactly once")
	}
}

func (f *edgeProviderFixture) makeRotationRetryReady(t *testing.T, op work.ID) {
	t.Helper()
	f.exec(t, "UPDATE codename.operations SET retry_at=clock_timestamp() WHERE org_id=$1 AND id=$2", f.org.String(), op.String())
}

// checkLostRotationWait covers RESTC-003: a rotation whose issued token was lost
// invalidates it without an edge executor, and running out of executor waits
// leaves the operation open instead of admitting the next rotation.
func (f *edgeProviderFixture) checkLostRotationWait(t *testing.T, signing *connectorSigningFixture, worker bootstrap.TunnelWorker,
	intake ports.ProviderMaterialIntake, resource string) {
	t.Helper()
	plan := map[string]any{"baseGeneration": 2, "compromised": true}
	rotated := f.apply(t, f.plan(t, resource+"/rotate/plan", plan, 201), 202)
	operation := model.OperationID(rotated.Metadata.Uid)
	n := f.notice(t, operation)
	probe := &rotationIntake{ProviderMaterialIntake: intake, loseBeforeCommit: true}
	worker.Materials = probe
	waiting := worker
	waiting.Connectors = nil
	org, id := f.org.String(), work.ID(operation).String()
	wait := func() (attempt int) {
		t.Helper()
		var unavailable interface{ ExecutorUnavailable() bool }
		if err := waiting.Handle(f.ctx, n); !errors.As(err, &unavailable) || !unavailable.ExecutorUnavailable() {
			t.Fatalf("실행기 없는 회전을 실행기 대기로 분류하지 않았습니다: %v", err)
		}
		require(t, f.admin.QueryRow(f.ctx, "SELECT coalesce(max(attempt),0) FROM codename.operation_steps WHERE org_id=$1 AND operation_id=$2",
			org, id).Scan(&attempt))
		return attempt
	}
	calls := f.recording.cfRotate
	// Neither a fresh rotation nor one whose step exists without a provider attempt has a token to invalidate.
	for range 2 {
		if wait() != 0 || f.recording.cfRotate != calls {
			t.Fatal("실행기 없이 새 회전의 제공자 호출을 시작했습니다")
		}
		key := ports.StepKey{OrganizationID: n.OrganizationID, OperationID: n.OperationID, Step: n.Step, TrustGeneration: n.TrustGeneration, HolderID: worker.Holder}
		state, err := f.worker.TunnelWorkStep(f.ctx, key)
		require(t, err)
		require(t, f.worker.EnsureStep(f.ctx, key, state.Digest, ports.ID{}, ports.ID{}))
	}
	var delayed interface{ RetryAfter() time.Duration }
	if err := worker.Handle(f.ctx, n); !errors.As(err, &delayed) || f.recording.cfRotate != calls+1 {
		t.Fatalf("유실된 회전 발급을 다시 시도하지 않았습니다: %v", err)
	}
	lost := bytes.Clone(f.recording.secret)
	defer clear(lost)
	// The reissue runs once the durable backoff of the lost issuance has passed.
	f.makeRotationRetryReady(t, work.ID(operation))
	reissued := wait()
	if probe.accepted != 1 || f.recording.cfRotate != calls+2 || bytes.Equal(lost, f.recording.secret) {
		t.Fatalf("실행기 없이 유실된 토큰을 한 번의 재회전으로 무효화하지 않았습니다(수락 %d, 회전 %d)", probe.accepted, f.recording.cfRotate-calls)
	}
	if wait() != reissued || f.recording.cfRotate != calls+2 {
		t.Fatal("토큰이 수락된 뒤의 실행기 대기가 회전 단계를 다시 잡았습니다")
	}
	f.exec(t, "UPDATE codename.operations SET executor_wait_count=8,retry_at=now() WHERE org_id=$1 AND id=$2", org, id)
	delay, err := f.worker.RecordExecutorWait(f.ctx, n)
	require(t, err)
	if state := f.operationState(t, operation); delay != 0 || state != "Held/result-unknown" {
		t.Fatalf("제공자 호출이 시작된 회전의 실행기 대기 소진이 확인 대기가 아닙니다: %s", state)
	}
	f.callHeaders(t, false, "POST", resource+"/rotate/plan", f.token, map[string]any{"baseGeneration": 3, "compromised": true},
		map[string]string{"Idempotency-Key": rand.Text()}, 409, nil)
	// The operator returns the held rotation to the queue once an executor is back.
	f.exec(t, "UPDATE codename.operations SET phase='Queued',reason=NULL,failure_class=NULL,executor_wait_count=0 WHERE org_id=$1 AND id=$2", org, id)
	f.recording.onConnector = func(step ports.ApprovedStepRef) {
		signing.signApproved(t, step, runtime.OutcomeRejected)
		f.recording.onConnector = nil
	}
	require(t, worker.Handle(f.ctx, n))
	require(t, worker.Handle(f.ctx, n))
	var tunnel server.Tunnel
	f.call(t, false, "GET", resource, f.token, nil, 200, &tunnel)
	if tunnel.Status.Phase != "Connected" || tunnel.Metadata.Generation != 3 || f.recording.cfRotate != calls+2 || f.recording.onConnector != nil {
		t.Fatal("대기에서 돌아온 회전이 같은 토큰 버전으로 끝나지 않았습니다")
	}
}

type rotationIntake struct {
	ports.ProviderMaterialIntake
	loseBeforeCommit, loseAfterCommit bool
	accepted                          int
	beforeFirst                       func(ports.ApprovedStepRef)
}

func (i *rotationIntake) AcceptIssued(ctx context.Context, step ports.ApprovedStepRef, payload ports.SealedProviderMaterial) (ports.SecretVersionRef, error) {
	if i.beforeFirst != nil {
		i.beforeFirst(step)
		i.beforeFirst = nil
	}
	if i.loseBeforeCommit {
		i.loseBeforeCommit = false
		return ports.SecretVersionRef{}, cpipc.UnconfirmedAcceptance{}
	}
	ref, err := i.ProviderMaterialIntake.AcceptIssued(ctx, step, payload)
	if err == nil {
		i.accepted++
		if i.loseAfterCommit {
			i.loseAfterCommit = false
			return ports.SecretVersionRef{}, cpipc.UnconfirmedAcceptance{}
		}
	}
	return ref, err
}

func (f *edgeProviderFixture) tailnetWorkMaterial(t *testing.T, operation model.OperationID, node work.ID) []byte {
	t.Helper()
	var material []byte
	err := f.admin.QueryRow(f.ctx, `SELECT material FROM codename.provider_tailnet_work
WHERE org_id=$1 AND operation_id=$2`, f.org.String(), work.ID(operation).String()).Scan(&material)
	require(t, err)
	for _, secret := range []string{fakeJoinKey, fakeTailnetAccessToken, fakeTailnetClientSecret} {
		if bytes.Contains(material, []byte(secret)) {
			t.Fatal("tailnet 작업 재료에 비밀 원문이 저장됨")
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(material))
	decoder.DisallowUnknownFields()
	var binding postgres.ProviderMaterialBinding
	require(t, decoder.Decode(&binding))
	if binding.Target != node || binding.Account != f.tailAccount || binding.Version.Purpose != "tailnet-join" ||
		binding.Version.SecretID == (work.ID{}) || binding.Version.VersionID == (work.ID{}) {
		t.Fatal("tailnet 작업 재료에 승인된 시크릿 참조가 없음")
	}
	return material
}

func (f *edgeProviderFixture) checkTailnetWork(t *testing.T) {
	plan := f.plan(t, f.orgPath()+"/servers/plan", server.ServerPlan{Name: "joined-node",
		ProviderAccountRef: new(server.UID(f.tailAccount)), Spec: server.ServerSpec{
			Roles: []server.AgentRole{"workload"}, Network: server.PrivateNetwork{Provider: "tailscale"},
		}}, 201)
	node := work.ID(plan.Spec.SubjectRef.Uid)
	operation := f.apply(t, plan, 202)
	if operation.Status.Phase != "Queued" {
		t.Fatalf("Tailscale registration did not queue credential issuance: %s", operation.Status.Phase)
	}
	op := model.OperationID(operation.Metadata.Uid)
	material := f.tailnetWorkMaterial(t, op, node)
	step := max(f.step+1, time.Now().Unix()/30)
	testTime := &testClock{now: time.Unix(step*30, 0)}
	auth, err := identity.New(f.identity, testTime, id.Random{}, f.install, f.key)
	require(t, err)
	ctx := f.identity.WithSession(f.ctx, f.session)
	worker := bootstrap.TailnetWorker{Store: f.worker, Installation: f.install, Holder: newFixtureID(t),
		TailnetWorkerDependencies: bootstrap.TailnetWorkerDependencies{Keys: f.storage, Egress: f.recording,
			Materials: postgres.ProviderIntake{Store: f.apiStore, Installation: f.install, ActiveKey: f.storage.CheckIssuedKey}}}
	n := f.notice(t, op)
	f.recording.loseTailnetCreate = true
	held := worker.Handle(f.ctx, n)
	assertTailnetWait(t, held)
	if phase := f.operationState(t, op); phase != "Held/result-unknown" {
		t.Fatalf("lost key response left operation in %s", phase)
	}
	assertTailnetWait(t, worker.Handle(f.ctx, n))
	if f.recording.tailscaleCreate != 1 {
		t.Fatal("worker reissued an uncertain key while it could still be valid")
	}
	f.exec(t, "UPDATE codename.operation_steps SET provider_attempt_started_at=clock_timestamp()-interval '12 minutes' WHERE org_id=$1 AND operation_id=$2",
		f.org.String(), work.ID(op).String())
	require(t, worker.Handle(f.ctx, n))
	require(t, worker.Handle(f.ctx, n))
	if issued := f.tailnetWorkMaterial(t, op, node); !bytes.Equal(material, issued) {
		t.Fatal("가입 키 발급 후 작업 재료 참조가 변경됨")
	}
	if f.recording.tailscaleCreate != 2 {
		t.Fatalf("worker did not issue one replacement after expiry (operation %s, calls %v)", f.operationState(t, op), f.recording.calls)
	}
	intent := plans.TailnetJoinIntent(f.actor.Ref(), node, op)
	var challenge server.StepUpChallenge
	f.call(t, false, "POST", "/api/v1/auth/step-up/challenge", f.token, map[string]any{
		"operation": "issueTailnetJoin", "orgRef": f.org, "targetRef": node, "requestDigest": "sha256:" + intent.Digest.String(),
	}, 200, &challenge)
	evidence := secretvalue.New([]byte(f.code(step)))
	defer evidence.Destroy()
	verification := ports.WithRequestID(ctx, model.RequestID(newFixtureID(t)))
	proof, err := auth.Verify(verification, f.session, model.ChallengeID(challenge.ChallengeId), evidence)
	require(t, err)
	defer proof.Destroy()
	headers := map[string]string{"Idempotency-Key": rand.Text()}
	require(t, proof.Reveal(func(value []byte) error {
		headers["Codename-Step-Up"] = strings.TrimPrefix(string(value), "cdn_step_")
		return nil
	}))
	path := f.orgPath() + "/servers/" + node.String() + "/tailnet-join"
	body := map[string]string{"operationRef": work.ID(op).String()}
	var first server.JoinMaterialIssued
	f.callHeaders(t, false, "POST", path, f.token, body, headers, 201, &first)
	if first.AuthKey != fakeJoinKey || !first.ExpiresAt.After(time.Now()) {
		t.Fatal("claimed key or expiry was invalid")
	}
	f.callHeaders(t, false, "POST", path, f.token, body, headers, 410, nil)
	var leaked bool
	require(t, f.admin.QueryRow(f.ctx, `SELECT EXISTS(SELECT FROM codename.audit_events WHERE safe_fields::text LIKE '%'||$1||'%')
		OR EXISTS(SELECT FROM codename.secret_payloads WHERE position(convert_to($1,'UTF8') IN ciphertext)>0)`, fakeJoinKey).Scan(&leaked))
	if leaked {
		t.Fatal("a raw join credential was stored outside the sealing boundary")
	}
}

func assertTailnetWait(t *testing.T, err error) {
	t.Helper()
	var delay interface{ RetryAfter() time.Duration }
	if !errors.As(err, &delay) || delay.RetryAfter() < 10*time.Minute {
		t.Fatalf("expected the tailnet lifetime and skew delay, got %v", err)
	}
}

func (f *edgeProviderFixture) checkSpecInventoryChange(t *testing.T) {
	project, environment, destination := newFixtureID(t), newFixtureID(t), newFixtureID(t)
	org := f.org.String()
	f.exec(t, "INSERT INTO codename.projects(org_id,id,name) VALUES($1,$2,'spec-project')", org, project.String())
	f.exec(t, "INSERT INTO codename.environments(org_id,project_id,id,name) VALUES($1,$2,$3,'spec-environment')", org, project.String(), environment.String())
	f.exec(t, "INSERT INTO codename.placement_groups(org_id,id,name,runtime,edge_server_id) VALUES($1,$2,'spec-target','docker',$3)", org, destination.String(), f.node.String())
	f.exec(t, "INSERT INTO codename.placement_group_grants VALUES($1,$2,$3,$4),($1,$2,$3,$5)",
		org, project.String(), environment.String(), f.group.String(), destination.String())
	path := f.orgPath() + "/projects/" + project.String() + "/environments/" + environment.String() + "/spec"
	service := map[string]string{"type": "web", "availability": "replicated"}
	services := map[string]any{"web": service, "old-service": service}
	main := map[string]any{"name": "web", "service": "web", "groupRef": f.group.String(), "replicas": 1}
	old := map[string]any{"name": "old-placement", "service": "old-service", "groupRef": f.group.String(), "replicas": 1}
	spec := map[string]any{"services": services, "placements": []any{main, old}}
	document := map[string]any{"apiVersion": "codename.example/v1alpha1", "kind": "Application",
		"metadata": map[string]string{"name": "spec-app"}, "spec": spec}
	generations := map[string]int{"Application/spec-app": 0}
	request := map[string]any{"documents": []any{document}, "baseGenerations": generations}
	f.apply(t, f.plan(t, path+"/plan", request, 201), 202)

	delete(services, "old-service")
	spec["placements"] = []any{main}
	main["groupRef"] = destination.String()
	generations["Application/spec-app"] = 1
	active, reserve := newFixtureID(t), newFixtureID(t)
	f.exec(t, "INSERT INTO codename.runtime_reservations(org_id,target_id,id,cpu_millicores,memory_bytes) VALUES($1,$2,$3,100,4096)",
		org, f.target.String(), reserve.String())
	f.exec(t, `INSERT INTO codename.assignments(org_id,project_id,environment_id,application_id,id,placement_id,group_id,slot,server_id,target_id,reservation_id)
		SELECT p.org_id,p.project_id,p.environment_id,p.application_id,$3,p.id,p.group_id,1,$4,$5,$6
		FROM codename.placements p WHERE p.org_id=$1 AND p.environment_id=$2 AND p.name='web'`,
		org, environment.String(), active.String(), f.node.String(), f.target.String(), reserve.String())
	f.callHeaders(t, false, "POST", path+"/plan", f.token, request, map[string]string{"Idempotency-Key": rand.Text()}, 409, nil)
	f.exec(t, "UPDATE codename.assignments SET retired_at=clock_timestamp() WHERE org_id=$1 AND id=$2", org, active.String())
	applied := f.apply(t, f.plan(t, path+"/plan", request, 201), 202)
	if applied.Status.Phase != "Succeeded" {
		t.Fatalf("inventory plan ended in %s", applied.Status.Phase)
	}
	var archivedService, archivedPlacement, moved bool
	require(t, f.admin.QueryRow(f.ctx, `SELECT
		EXISTS(SELECT FROM codename.services WHERE org_id=$1 AND environment_id=$2 AND name='old-service' AND archived_at IS NOT NULL),
		EXISTS(SELECT FROM codename.placements WHERE org_id=$1 AND environment_id=$2 AND name='old-placement' AND archived_at IS NOT NULL AND desired_replicas=0),
		EXISTS(SELECT FROM codename.placements WHERE org_id=$1 AND environment_id=$2 AND name='web' AND group_id=$3 AND archived_at IS NULL)`,
		org, environment.String(), destination.String()).Scan(&archivedService, &archivedPlacement, &moved))
	if !archivedService || !archivedPlacement || !moved {
		t.Fatal("specification inventory was not reconciled")
	}
}

func (f *edgeProviderFixture) checkSpecRouteChanges(t *testing.T) {
	env, app := f.routeFixture(t, "spec-route-project")
	request := map[string]any{}
	generations := map[string]int{}
	var documents []any
	f.recording.routeProof = true
	for _, name := range []string{"spec-route-b", "spec-route-a"} {
		spec := f.routeSpec(name, app)
		add := f.plan(t, env+"/routes/plan", map[string]any{"name": name, "baseGeneration": 0, "spec": spec}, 201)
		if add.Status.OwnershipChallenge == nil {
			t.Fatal("manual route plan did not yield ownership evidence")
		}
		f.recording.txt = add.Status.OwnershipChallenge.TxtValue
		f.apply(t, add, 202)
		spec["port"] = "admin"
		documents = append(documents, map[string]any{"apiVersion": "codename.example/v1alpha1", "kind": "Route",
			"metadata": map[string]string{"name": name}, "spec": spec})
		generations["Route/"+name] = 1
	}
	request["documents"], request["baseGenerations"] = documents, generations
	operation := f.apply(t, f.plan(t, env+"/spec/plan", request, 201), 202)
	if operation.Status.Phase != "Queued" {
		t.Fatalf("specification route operation ended in %s", operation.Status.Phase)
	}
	result, err := f.admin.Query(f.ctx, `SELECT w.step_no,r.name::text,w.route_generation::bigint,w.desired->>'port',r.pending_change
		FROM codename.spec_route_work w JOIN codename.routes r ON (r.org_id,r.id)=(w.org_id,w.route_id) AND r.pending_operation_id=w.operation_id
		JOIN codename.outbox out ON (out.org_id,out.operation_id)=(w.org_id,w.operation_id) AND (out.payload->>'step_no')::integer=w.step_no
		WHERE w.org_id=$1 AND w.operation_id=$2 AND out.event_kind='operation.step'
		ORDER BY w.step_no`, f.org.String(), operation.Metadata.Uid.String())
	require(t, err)
	defer result.Close()
	for index, expected := range []string{"spec-route-a", "spec-route-b"} {
		if !result.Next() {
			t.Fatalf("missing specification Route step %d", index+1)
		}
		var step int
		var name, port, change string
		var generation int64
		require(t, result.Scan(&step, &name, &generation, &port, &change))
		if step != index+1 || name != expected || generation != 2 || port != "admin" || change != "dns-change" {
			t.Fatalf("incorrect specification Route step %d for %s", step, name)
		}
	}
	if result.Next() {
		t.Fatal("specification scheduled extra route work")
	}
	require(t, result.Err())
	result.Close()
	for _, number := range []work.StepNumber{1, 2} {
		notice := ports.DispatchNotice{DispatchRef: ports.DispatchRef{OrganizationID: f.org},
			OperationID: model.OperationID(operation.Metadata.Uid), Step: number, TrustGeneration: 1}
		route, found, err := f.worker.ReadSpecRouteWork(f.ctx, notice)
		require(t, err)
		if !found || route.RouteID == (ports.ID{}) || route.Generation != 2 || route.PlanDigest == (ports.Digest{}) {
			t.Fatalf("approved route work %d did not reach the worker", number)
		}
	}
}

func (f *edgeProviderFixture) operationState(t *testing.T, operation model.OperationID) string {
	t.Helper()
	var state string
	require(t, f.admin.QueryRow(f.ctx, "SELECT phase::text||'/'||coalesce(reason,'') FROM codename.operations WHERE org_id=$1 AND id=$2",
		f.org.String(), work.ID(operation).String()).Scan(&state))
	return state
}

type edgeProviderRecording struct {
	onConnector                                   func(ports.ApprovedStepRef)
	calls                                         []string
	fixture                                       *edgeProviderFixture
	remote, connectorID                           string
	origin                                        netip.Addr
	secret                                        []byte
	routeProof                                    bool
	txt                                           string
	cfCreate, cfRotate, cfDelete, tailscaleCreate int
	onRotate, beforeCreate                        func()
	deleted, connected, loseTailnetCreate         bool
	accountReply                                  int
	verifyZone                                    bool
}

func (r *edgeProviderRecording) Do(_ context.Context, dest ports.ApprovedDestination, request ports.BoundedRequest) (ports.BoundedResponse, error) {
	url, err := dest.ResolveURL(request.URL)
	if err != nil {
		return ports.BoundedResponse{}, err
	}
	r.calls = append(r.calls, request.Method+" "+url.Path)
	switch url.Hostname() {
	case "api.cloudflare.com":
		return r.cloudflare(request.Method, url.Path, request.Body)
	case "api.tailscale.com":
		return r.tailscale(request.Method, url.Path, request.Body)
	default:
		return ports.BoundedResponse{}, errcode.REQ006
	}
}

func (r *edgeProviderRecording) cloudflare(method, path string, body []byte) (ports.BoundedResponse, error) {
	accountPath := "/client/v4/accounts/" + fakeCFAccount
	tunnels := accountPath + "/cfd_tunnel"
	name := "codename-" + r.fixture.install.String() + "-" + r.fixture.group.String()
	remote := map[string]any{"id": r.remote, "name": name, "account_tag": fakeCFAccount, "config_src": "cloudflare", "deleted_at": nil}
	if r.deleted {
		remote["deleted_at"] = time.Now().UTC()
	}
	switch {
	case path == accountPath+"/tokens/verify":
		if r.accountReply != 0 {
			return ports.BoundedResponse{Status: r.accountReply, Header: map[string][]string{"Retry-After": {"7"}}}, nil
		}
		return cfReply(map[string]any{"id": fakeCFTokenID, "status": "active"})
	case path == accountPath+"/tokens/"+fakeCFTokenID:
		if r.verifyZone {
			return cfReply(recordedZoneToken())
		}
		return cfReply(map[string]any{"id": fakeCFTokenID, "status": "active", "policies": []map[string]any{{
			"effect": "allow", "resources": map[string]string{"com.cloudflare.api.account." + fakeCFAccount: "*"},
			"permission_groups": []map[string]string{{"name": "Cloudflare Tunnel Write"}},
		}}})
	case path == "/client/v4/zones/"+fakeCFZoneID:
		return cfReply(map[string]any{"id": fakeCFZoneID, "name": "example.test", "account": map[string]string{"id": fakeCFAccount}})
	case path == tunnels && method == "GET":
		if r.beforeCreate != nil {
			r.beforeCreate()
		}
		return cfReply([]any{})
	case path == tunnels && method == "POST":
		r.cfCreate++
		return cfReply(remote)
	case path == tunnels+"/"+r.remote && method == "GET":
		return cfReply(remote)
	case path == tunnels+"/"+r.remote && method == "PATCH":
		r.cfRotate++
		if r.onRotate != nil {
			r.onRotate()
		}
		var patch struct {
			Secret []byte `json:"tunnel_secret"`
		}
		if err := json.Unmarshal(body, &patch); err != nil {
			return ports.BoundedResponse{}, err
		}
		r.secret = patch.Secret
		return cfReply(remote)
	case path == tunnels+"/"+r.remote && method == "DELETE":
		r.deleted = true
		r.cfDelete++
		return cfReply(remote)
	case path == tunnels+"/"+r.remote+"/token":
		claims, _ := json.Marshal(map[string]any{"a": fakeCFAccount, "t": r.remote, "s": r.secret})
		return cfReply(base64.StdEncoding.EncodeToString(claims))
	case path == tunnels+"/"+r.remote+"/connections" && method == "DELETE":
		r.connected = false
		return cfReply(map[string]any{})
	case path == tunnels+"/"+r.remote+"/connections":
		if !r.connected {
			return cfReply([]any{})
		}
		return cfReply([]any{map[string]any{"id": r.connectorID, "conns": []map[string]any{{"client_id": r.connectorID, "origin_ip": r.origin.String()}}}})
	default:
		return ports.BoundedResponse{}, errcode.REQ006
	}
}

func recordedZoneToken() map[string]any {
	return map[string]any{"id": fakeCFTokenID, "status": "active", "policies": []map[string]any{
		{"effect": "allow", "resources": map[string]string{"com.cloudflare.api.account." + fakeCFAccount: "*"},
			"permission_groups": []map[string]string{{"name": "Account API Tokens Read"}}},
		{"effect": "allow", "resources": map[string]string{"com.cloudflare.api.account.zone." + fakeCFZoneID: "*"},
			"permission_groups": []map[string]string{{"name": "DNS Write"}}},
	}}
}

func cfReply(value any) (ports.BoundedResponse, error) {
	return edgeReply(map[string]any{"success": true, "result": value})
}

func edgeReply(value any) (ports.BoundedResponse, error) {
	body, err := json.Marshal(value)
	return ports.BoundedResponse{Status: 200, Body: body}, err
}

func (r *edgeProviderRecording) tailscale(method, path string, body []byte) (ports.BoundedResponse, error) {
	if path == "/api/v2/oauth/token" {
		return edgeReply(map[string]string{"access_token": fakeTailnetAccessToken, "scope": "auth_keys", "token_type": "Bearer"})
	}
	if method == "GET" && path == "/api/v2/tailnet/recorded.example.test/keys" {
		return edgeReply(map[string]any{"keys": []any{}})
	}
	if method == "POST" && path == "/api/v2/tailnet/recorded.example.test/keys" {
		r.tailscaleCreate++
		if r.loseTailnetCreate {
			r.loseTailnetCreate = false
			return ports.BoundedResponse{}, errors.New("recorded provider disconnected after accepting the request")
		}
		var request struct {
			Expiry int `json:"expirySeconds"`
		}
		if err := json.Unmarshal(body, &request); err != nil || request.Expiry < 1 || request.Expiry > 600 {
			return ports.BoundedResponse{}, errcode.REQ006
		}
		now := time.Now().UTC().Truncate(time.Second)
		return edgeReply(map[string]any{"id": "synthetic-key-id", "key": fakeJoinKey, "created": now, "expires": now.Add(time.Duration(request.Expiry) * time.Second),
			"capabilities": map[string]any{"devices": map[string]any{"create": map[string]any{"preauthorized": true, "tags": []string{"tag:codename-server"}}}}})
	}
	return ports.BoundedResponse{}, errcode.REQ006
}

func (r *edgeProviderRecording) Check(ctx context.Context, step ports.ApprovedStepRef, work postgres.TunnelWork) error {
	edge, err := r.fixture.worker.TunnelConnectorTarget(ctx, step.Fence, work)
	if err != nil {
		return err
	}
	if edge != r.fixture.node {
		return errcode.TUN001
	}
	return nil
}

func (r *edgeProviderRecording) Ensure(ctx context.Context, step ports.ApprovedStepRef, work postgres.TunnelWork) (bootstrap.TunnelConnectorState, error) {
	ref, cipher, err := r.fixture.worker.TunnelConnectorCredential(ctx, step.Fence, work)
	if err != nil {
		return bootstrap.TunnelConnectorState{}, err
	}
	err = r.fixture.storage.WithProviderVersion(r.fixture.actor.Ref(), ref, cipher, func(value secretvalue.Value) error {
		return value.Reveal(func(raw []byte) error {
			if len(raw) == 0 || ref.VersionID != work.Connector || ref.Purpose != "connector" {
				return errcode.SECRET001
			}
			return nil
		})
	})
	if err != nil {
		return bootstrap.TunnelConnectorState{}, err
	}
	if r.onConnector != nil {
		r.onConnector(step)
	}
	r.connected = true
	return bootstrap.TunnelConnectorState{Current: []bootstrap.TunnelConnector{{ID: r.connectorID, Origin: r.origin}}}, nil
}
func (*edgeProviderRecording) RetirePrevious(context.Context, ports.ApprovedStepRef, postgres.TunnelWork) error {
	return nil
}
func (r *edgeProviderRecording) Stop(context.Context, ports.ApprovedStepRef, postgres.TunnelWork) error {
	r.connected = false
	return nil
}
