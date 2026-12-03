//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/secrets"
	"github.com/codename-dev/codename/internal/cp/bootstrap"
	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func parityAPIEnvironment(t *testing.T) []string {
	t.Helper()
	socket := filepath.Join(t.TempDir(), "worker.sock")
	return append(enrollmentEnvironment(t), "CODENAME_EDGE_CHECK_SOCKET="+socket,
		"CODENAME_EDGE_CHECK_WORKER_UID="+strconv.Itoa(os.Geteuid()+1))
}

func (s *surfaces) productionVerification(t *testing.T) {
	t.Run("RouteReservation", s.productionRouteVerification)
	t.Run("ProviderScope", s.productionProviderVerification)
	t.Run("TailnetClaim", s.productionTailnetClaim)
	t.Run("UnavailableVerifier", s.productionUnavailableVerifier)
}

func (s *surfaces) productionRouteVerification(t *testing.T) {
	t.Helper()
	route := s.ops["verifyRoute"]
	got, status := s.rest(t, route, s.token, "{}", "")
	if !got.OK || status != 200 {
		t.Fatalf("운영 조립 경로의 예약 확인 HTTP %d: %s", status, got)
	}
	encoded, err := json.Marshal(got.Body)
	require(t, err)
	var result server.Verification
	require(t, json.Unmarshal(encoded, &result))
	if len(result.Conditions) != 1 || result.Conditions[0].Reason != "ReservationBound" || result.Conditions[0].Status != "True" {
		t.Fatalf("예약 검증 결과 = %+v", result.Conditions)
	}
}

func (s *surfaces) edgeCheckKeys(t *testing.T, purpose ports.SecretPurpose) (*secrets.StorageKeyring, *secrets.StorageKeyring) {
	t.Helper()
	masterRecipient, master, err := secrets.GenerateMasterKey()
	require(t, err)
	defer master.Destroy()
	recipient, wrapped, err := secrets.GenerateStorageKey(masterRecipient, purpose)
	require(t, err)
	public, err := secrets.NewPublicKeyring(map[ports.SecretPurpose]string{purpose: recipient})
	require(t, err)
	private, err := public.Unlock(master, map[ports.SecretPurpose][]secrets.Ciphertext{purpose: {wrapped}})
	require(t, err)
	return public, private
}

func (s *surfaces) seedProviderVersion(t *testing.T, keys *secrets.StorageKeyring, purpose ports.SecretPurpose, value string) ports.SecretVersionRef {
	t.Helper()
	version := ports.SecretVersionRef{Purpose: purpose, SecretID: newFixtureID(t), VersionID: newFixtureID(t)}
	secret := secretvalue.New([]byte(value))
	defer secret.Destroy()
	mac := secretvalue.New(bytes.Repeat([]byte{1}, 32))
	defer mac.Destroy()
	payload, err := secrets.SealApprovedVersionStage(keys, mac, ports.SecretStageIntent{
		Plan: model.ChangePlan{ID: model.PlanID(newFixtureID(t)), Scope: s.refAtOrg(), Subject: model.SubjectID(s.subject),
			ExpiresAt: time.Now().Add(time.Minute)},
		Stage: ports.StagedValueRef(newFixtureID(t)), Version: version,
	}, secret)
	require(t, err)
	_, err = s.admin.Exec(s.ctx, `INSERT INTO codename.secret_refs(org_id,id,secret_key,delivery_mode)
VALUES($1,$2,$3,'file')`, s.orgID(), version.SecretID, "EDGE_FIXTURE_"+strings.ToUpper(strings.ReplaceAll(version.SecretID.String(), "-", "")))
	require(t, err)
	_, err = s.admin.Exec(s.ctx, `INSERT INTO codename.secret_versions(org_id,secret_id,id,version_no,purpose)
VALUES($1,$2,$3,1,$4)`, s.orgID(), version.SecretID, version.VersionID, version.Purpose)
	require(t, err)
	_, err = s.admin.Exec(s.ctx, `INSERT INTO codename.secret_payloads(org_id,version_id,purpose,key_id,ciphertext)
VALUES($1,$2,$3,$4,$5)`, s.orgID(), version.VersionID, version.Purpose, payload.Payload.KeyID, payload.Payload.Data)
	require(t, err)
	return version
}

func (s *surfaces) openEdgeWorker(t *testing.T, keys *secrets.StorageKeyring, outbound ports.Egress) bootstrap.EdgeWorkerChecks {
	t.Helper()
	store, err := postgres.OpenWorker(s.ctx, s.workerDSN, s.installation, 2, postgres.DefaultLeaseTTL)
	require(t, err)
	t.Cleanup(store.Close)
	return bootstrap.EdgeWorkerChecks{Store: store, Installation: s.installation, Keys: keys, Egress: outbound}
}

type providerCheckEgress struct {
	account, zone string
	calls         int
}

func (f *providerCheckEgress) Do(_ context.Context, dest ports.ApprovedDestination, req ports.BoundedRequest) (ports.BoundedResponse, error) {
	if _, err := dest.ResolveURL(req.URL); err != nil {
		return ports.BoundedResponse{}, err
	}
	parsed, err := url.Parse(req.URL)
	if err != nil || req.Method != http.MethodGet || len(req.Header["Authorization"]) != 1 ||
		req.Header["Authorization"][0] != "Bearer provider-fixture-credential" || parsed.Host != "api.cloudflare.com" {
		return ports.BoundedResponse{}, errcode.PROVIDER001
	}
	f.calls++
	const token = "cccccccccccccccccccccccccccccccc"
	var result string
	switch parsed.Path {
	case "/client/v4/accounts/" + f.account + "/tokens/verify":
		result = fmt.Sprintf(`{"id":%q,"status":"active"}`, token)
	case "/client/v4/accounts/" + f.account + "/tokens/" + token:
		result = fmt.Sprintf(`{"id":%q,"status":"active","policies":[{"effect":"allow","permission_groups":[{"name":"DNS Write"}],"resources":{"com.cloudflare.api.account.zone.%s":"*"}}]}`,
			token, f.zone)
	case "/client/v4/zones/" + f.zone:
		result = fmt.Sprintf(`{"id":%q,"name":"example.test","account":{"id":%q}}`, f.zone, f.account)
	default:
		return ports.BoundedResponse{}, errcode.PROVIDER001
	}
	return ports.BoundedResponse{Status: 200, Body: []byte(`{"success":true,"result":` + result + "}")}, nil
}

func (s *surfaces) productionProviderVerification(t *testing.T) {
	public, private := s.edgeCheckKeys(t, "provider-cloudflare")
	version := s.seedProviderVersion(t, public, "provider-cloudflare", "provider-fixture-credential")
	account := newFixtureID(t)
	outbound := &providerCheckEgress{account: strings.Repeat("a", 32), zone: strings.Repeat("b", 32)}
	_, err := s.admin.Exec(s.ctx, `INSERT INTO codename.provider_accounts
(org_id,id,name,provider_type,provider_account_id,credential_version_id,requested_zone_refs)
VALUES($1,$2,'actual-provider-check','cloudflare',$3,$4,ARRAY[$5]::text[])`, s.orgID(), account,
		outbound.account, version.VersionID, outbound.zone)
	require(t, err)
	worker := s.openEdgeWorker(t, private, outbound)
	result, err := worker.VerifyProvider(s.ctx, s.orgID(), ports.ProviderAccountRef(account))
	require(t, err)
	if !result.Verified || result.Account != ports.ProviderAccountRef(account) || outbound.calls != 3 {
		t.Fatalf("실제 어댑터의 범위 검증 결과 = %+v, 호출 = %d", result, outbound.calls)
	}
	_, err = worker.VerifyProvider(s.ctx, s.other, ports.ProviderAccountRef(account))
	if !errors.Is(err, errcode.RES001) || outbound.calls != 3 {
		t.Fatalf("다른 조직에서 공급자를 호출함: %v", err)
	}
}

func (s *surfaces) productionTailnetClaim(t *testing.T) {
	public, private := s.edgeCheckKeys(t, "tailnet-join")
	node, operation := s.seedTailnetOperation(t, public)
	worker := s.openEdgeWorker(t, private, nil)
	scope, err := model.NewTenantScope(s.principal, work.ScopeOrganization, s.refAtOrg())
	require(t, err)
	intent := plans.TailnetJoinIntent(scope.Ref(), node, operation)
	proof := secretvalue.New([]byte("cdn_step_" + s.prove(t, intent)))
	defer proof.Destroy()
	ctx := s.backend.WithSession(ports.WithRequestID(s.ctx, model.RequestID(newFixtureID(t))), s.session)
	if _, err := s.backend.AdmitTailnetJoin(ctx, scope, s.session, node, operation, proof, s.auth); !errors.Is(err, errcode.RES001) {
		t.Fatalf("발급이 잠긴 설치에서 가입 수령을 허용함: %v", err)
	}
	_, err = s.admin.Exec(s.ctx, "UPDATE codename.installations SET issuance_locked=false WHERE id=$1", s.installation)
	require(t, err)
	t.Cleanup(func() {
		_, err := s.admin.Exec(s.ctx, "UPDATE codename.installations SET issuance_locked=true WHERE id=$1", s.installation)
		require(t, err)
	})
	if _, err := s.backend.AdmitTailnetJoin(ctx, scope, s.session, newFixtureID(t), operation, proof, s.auth); !errors.Is(err, errcode.RES001) {
		t.Fatalf("다른 서버의 승인 증명을 받음: %v", err)
	}
	admission, err := s.backend.AdmitTailnetJoin(ctx, scope, s.session, node, operation, proof, s.auth)
	if err != nil {
		s.describeTailnetFixture(t, node, operation, err)
	}
	if _, err := s.backend.AdmitTailnetJoin(ctx, scope, s.session, node, operation, proof, s.auth); !errors.Is(err, errcode.PLAN002) {
		t.Fatalf("가입 수령 승인을 재사용함: %v", err)
	}
	value, expiry, err := worker.Redeem(ctx, admission)
	require(t, err)
	defer value.Destroy()
	require(t, value.Reveal(func(raw []byte) error {
		if string(raw) != "tskey-test-only-tailnet" || !expiry.After(time.Now()) {
			return errors.New("가입 자격 또는 만료가 일치하지 않음")
		}
		return nil
	}))
	if _, _, err := worker.Redeem(ctx, admission); !errors.Is(err, errcode.PLAN002) {
		t.Fatalf("워커에서 가입 키를 두 번 반환함: %v", err)
	}
}

func (s *surfaces) seedTailnetOperation(t *testing.T, keys *secrets.StorageKeyring) (work.ID, model.OperationID) {
	t.Helper()
	providerKeys, _ := s.edgeCheckKeys(t, "provider-tailscale")
	credential := s.seedProviderVersion(t, providerKeys, "provider-tailscale", "unused-fixture-oauth")
	account := newFixtureID(t)
	_, err := s.admin.Exec(s.ctx, `INSERT INTO codename.provider_accounts
(org_id,id,name,provider_type,provider_account_id,credential_version_id,active,scope_verified_at)
VALUES($1,$2,'tailnet-claim-fixture','tailscale','example.test',$3,true,now())`, s.orgID(), account, credential.VersionID)
	require(t, err)
	// A server plan only accepts a tailnet account that owns the server tag.
	_, err = s.admin.Exec(s.ctx, "INSERT INTO codename.provider_tailnet_tags(org_id,account_id,tag) VALUES($1,$2,'tag:codename-server')",
		s.orgID(), account)
	require(t, err)
	body := server.ServerPlan{Name: "tailnet-claim-target", ProviderAccountRef: new(server.UID(account)),
		Spec: server.ServerSpec{Network: server.PrivateNetwork{Provider: "tailscale"}, Roles: []server.AgentRole{"workload"}}}
	plan := s.plan(t, s.org+"/servers/plan", s.token, body, 201)
	op := s.apply(t, plan, s.token, "", nil, 202)
	var node work.ID
	require(t, s.admin.QueryRow(s.ctx, "SELECT id::text FROM codename.servers WHERE org_id=$1 AND name=$2", s.orgID(), body.Name).Scan((*stringID)(&node)))
	version := s.seedProviderVersion(t, keys, "tailnet-join", "tskey-test-only-tailnet")
	_, err = s.admin.Exec(s.ctx, `INSERT INTO codename.tailnet_join_material
(org_id,id,server_id,account_id,operation_id,token_version_id,expires_at)
VALUES($1,$2,$3,$4,$5,$6,now() + interval '2 minutes')`,
		s.orgID(), newFixtureID(t), node, account, work.ID(op.Metadata.Uid), version.VersionID)
	require(t, err)
	// The worker closes the server operation once it has issued the join key.
	_, err = s.admin.Exec(s.ctx, "UPDATE codename.operations SET phase='Succeeded', finished_at=clock_timestamp() WHERE org_id=$1 AND id=$2",
		s.orgID(), work.ID(op.Metadata.Uid))
	require(t, err)
	return node, model.OperationID(op.Metadata.Uid)
}

func (s *surfaces) productionUnavailableVerifier(t *testing.T) {
	t.Helper()
	cluster := s.ops["verifyCluster"]
	got, status := s.rest(t, cluster, s.token, "{}", "")
	// Cluster checks run under the connector identity; the API holds no verifier until results reach it.
	if status != 503 || got.code() != "E-PLATFORM-002" {
		t.Fatalf("미구성 커넥터 검증 HTTP %d: %s", status, got)
	}
	provider := s.ops["verifyProviderAccount"]
	got, status = s.rest(t, provider, s.token, "{}", "")
	if got.code() != "E-PROVIDER-002" {
		t.Fatalf("연결되지 않은 워커 검증 HTTP %d: %s", status, got)
	}
	var access server.AccessStatus
	s.call(t, false, http.MethodGet, "/api/v1/access", s.token, nil, 200, &access)
	if access.TailnetJoinAvailable == nil || *access.TailnetJoinAvailable {
		t.Fatal("연결되지 않은 워커의 Tailnet 가입을 공표함")
	}
}

func (s *surfaces) describeTailnetFixture(t *testing.T, node work.ID, op model.OperationID, err error) {
	t.Helper()
	var state []byte
	queryErr := s.admin.QueryRow(s.ctx, `
SELECT jsonb_build_object('operationPhase', o.phase, 'operationScope', o.scope_kind, 'matchedSubject', o.subject_id=$3,
    'matchedActor', o.actor_id=$4, 'action', o.action, 'actorKind', p.actor_kind, 'authority',o.authority,
    'planPhase', p.phase, 'network', s.network_provider, 'inputNetwork', p.typed_input #>> '{spec,network,provider}',
    'matchingAccount',s.provider_account_id::text=p.typed_input ->> 'providerAccountRef',
    'policy',z.policy_generation=o.policy_generation, 'trust',i.trust_generation=o.trust_generation,
    'issuanceLock',i.issuance_locked, 'restoreLock',i.restore_locked, 'upgradeLock',i.upgrade_failed_locked,
    'member',member.role, 'revoked',member.revoked_at IS NOT NULL)
FROM codename.operations o
JOIN codename.change_plans p ON (p.org_id,p.id)=(o.org_id,o.plan_id)
JOIN codename.organizations z ON z.id=o.org_id
JOIN codename.installations i ON i.id=z.installation_id
JOIN codename.servers s ON (s.org_id,s.id)=(o.org_id,$3)
LEFT JOIN codename.memberships member ON (member.org_id,member.user_id)=(o.org_id,o.actor_id)
WHERE (o.org_id,o.id)=($1,$2)`, s.orgID(), work.ID(op), node, s.subject).Scan(&state)
	t.Fatalf("가입 수령 승인: %v, 픽스처 상태 %s (%v)", err, state, queryErr)
}
