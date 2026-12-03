//go:build integration

package routing_test

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/cloudflare"
	"github.com/codename-dev/codename/internal/cp/bootstrap"
	"github.com/codename-dev/codename/internal/domain/providers"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/egress"
	"k8s.io/apimachinery/pkg/util/wait"
)

const (
	cfAccount    = "00000000-0000-4000-8000-0000000000f1"
	cfSecret     = "00000000-0000-4000-8000-0000000000f2"
	cfCredential = "00000000-0000-4000-8000-0000000000f3"
	cfTunnel     = "00000000-0000-4000-8000-0000000000f4"
	cfRemote     = "76411fe7-87d1-4be5-8241-c972952f1831"
	cfAccountID  = "11111111111111111111111111111111"
	cfZone       = "22222222222222222222222222222222"
	cfOldRecord  = "33333333333333333333333333333333"
	cfNewRecord  = "44444444444444444444444444444444"
)

func fixtureRouteCredential() ports.SecretVersionRef {
	return ports.SecretVersionRef{SecretID: routeID(cfSecret), VersionID: routeID(cfCredential), Purpose: "provider-cloudflare"}
}

func TestApprovedRouteNetworkWork(t *testing.T) {
	keys := routeCertificates(t)
	db := openRouteDatabase(t, keys, "10.12.0.2")
	paths := &networkPaths{}
	cf := newRouteCloudflareMock(db)
	db.startRouteControl(keys, bootstrap.RouteNetworkRuntime{Paths: paths, OpenDNS: cf.open})
	db.seedCloudflareRoute()
	wanted := []ports.RouteDNSRecord{{Type: "CNAME", Value: cfRemote + ".cfargotunnel.com", Proxy: true, TTL: 1}}
	switchPlan := ports.RouteNetworkInput{Generation: 2, Zone: cfZone, Credential: fixtureRouteCredential(), Before: []ports.RouteDNSRecord{
		{RemoteRef: cfOldRecord, Type: "A", Value: "1.1.1.1", TTL: 2},
	}, After: wanted}
	op := db.applyNetworkRoute("planRouteSet", switchPlan)
	db.waitNetwork(op, "tunnel", "cloudflare", 4)
	cf.assertBatches(t, 1, 1)
	paths.assert(t, []providers.Exposure{providers.Tunnel}, []providers.Exposure{providers.Edge})
	t.Log("관리 DNS의 기존 원격 ID를 대조하고 단일 배치로 전환했습니다. 전파 확인과 TTL 이후에만 에지를 회수했습니다.")

	deletePlan := ports.RouteNetworkInput{Generation: 3, Zone: cfZone, Credential: fixtureRouteCredential(), Before: []ports.RouteDNSRecord{
		{RemoteRef: cfNewRecord, Type: "CNAME", Value: wanted[0].Value, Proxy: true, TTL: 1},
	}}
	removed := db.applyNetworkRoute("planRouteDelete", deletePlan)
	db.waitDeleted(removed)
	db.verifyFinalizationReplay(removed)
	cf.assertBatches(t, 2, 0)
	paths.assert(t, []providers.Exposure{providers.Tunnel}, []providers.Exposure{providers.Edge, providers.Tunnel})
	t.Log("관리 DNS와 터널 경로를 회수한 뒤 승인 작업에 결속된 API 거래에서 라우트를 삭제했습니다.")
}

func TestApprovedRouteManagedToManualDNS(t *testing.T) {
	keys := routeCertificates(t)
	db := openRouteDatabase(t, keys, "10.12.0.2")
	cf := newRouteCloudflareMock(db)
	db.startRouteControl(keys, bootstrap.RouteNetworkRuntime{OpenDNS: cf.open})
	db.seedCloudflareRoute()
	op := db.applyManualDNSPlan()
	err := wait.PollUntilContextTimeout(db.ctx, 100*time.Millisecond, 30*time.Second, true, func(ctx context.Context) (bool, error) {
		var phase, mode, exposure string
		var seen, records, reservations int64
		var pending, account bool
		err := db.admin.QueryRow(ctx, `SELECT o.phase,r.dns_mode,r.exposure_mode,r.observed_generation,
			r.pending_operation_id IS NOT NULL,r.account_id IS NOT NULL,
			(SELECT count(*) FROM dns_records d WHERE (d.org_id,d.route_id)=(r.org_id,r.id)),
			(SELECT count(*) FROM host_reservations h WHERE (h.org_id,h.route_id)=(r.org_id,r.id))
			FROM operations o JOIN routes r ON (r.org_id,r.id)=(o.org_id,o.subject_id)
			WHERE o.org_id=$1 AND o.id=$2`, edgeOrg, op.op).
			Scan(&phase, &mode, &exposure, &seen, &pending, &account, &records, &reservations)
		return phase == "Succeeded" && mode == "manual" && exposure == "edge" &&
			seen == op.generation && !pending && !account && records == 0 && reservations == 1, err
	})
	check(t, err)
	cf.assertBatches(t, 1, 0)
}

func (db *routeDatabase) applyManualDNSPlan() acceptedRoute {
	t := db.t
	t.Helper()
	op := acceptedRoute{op: randomRouteID(t), plan: randomRouteID(t), generation: 2}
	raw, err := json.Marshal(map[string]ports.RouteNetworkInput{"routeDNSChange": {
		Generation: 2, Zone: cfZone, Credential: fixtureRouteCredential(),
		Before: []ports.RouteDNSRecord{{RemoteRef: cfOldRecord, Type: "A", Value: "1.1.1.1", TTL: 2}},
	}})
	check(t, err)
	op.digest = routePlanDigest(op.plan, raw)
	tx, err := db.api.Begin(db.ctx)
	check(t, err)
	defer func() { _ = tx.Rollback(context.WithoutCancel(db.ctx)) }()
	db.applyRouteOperation(tx, op, "planRouteSet", raw)
	db.txExec(tx, `UPDATE routes SET pending_operation_id=$3, route_generation=$4,pending_change='dns-change'
		WHERE org_id=$1 AND id=$2`, edgeOrg, edgeRoute, op.op, op.generation)
	db.enqueueAcceptedRoute(tx, op)
	check(t, tx.Commit(db.ctx))
	return op
}

func (db *routeDatabase) seedCloudflareAccount() {
	t := db.t
	t.Helper()
	db.exec(db.admin, `INSERT INTO secret_refs (org_id,id,secret_key,delivery_mode) VALUES ($1,$2,'CF_PROVIDER','file')`, edgeOrg, cfSecret)
	db.exec(db.admin, `INSERT INTO secret_versions (org_id,secret_id,id,version_no,purpose) VALUES ($1,$2,$3,1,'provider-cloudflare')`,
		edgeOrg, cfSecret, cfCredential)
	db.exec(db.admin, `INSERT INTO provider_accounts (org_id,id,name,provider_type,provider_account_id,credential_version_id,scope_verified_at,active)
		VALUES ($1,$2,'route-cloudflare','cloudflare',$3,$4,now(),true)`, edgeOrg, cfAccount, cfAccountID, cfCredential)
	db.exec(db.admin, `INSERT INTO provider_zones (org_id,account_id,zone_id,zone_name) VALUES ($1,$2,$3,'r5b.test')`, edgeOrg, cfAccount, cfZone)
	db.exec(db.admin, `INSERT INTO tunnels (org_id,id,group_id,account_id,remote_id,phase,connector_count)
		VALUES ($1,$2,$3,$4,$5,'Connected',1)`, edgeOrg, cfTunnel, edgeGroup, cfAccount, cfRemote)
}

func (db *routeDatabase) seedCloudflareRoute() {
	t := db.t
	t.Helper()
	db.seedCloudflareAccount()
	tx, err := db.admin.Begin(db.ctx)
	check(t, err)
	defer func() { _ = tx.Rollback(context.WithoutCancel(db.ctx)) }()
	db.txExec(tx, `INSERT INTO routes (org_id,project_id,environment_id,application_id,service_id,id,host,port_name,exposure_mode,
		dns_mode,routing_mode,tls_termination,selected_group_id,account_id,approved_origin_addresses,observed_generation)
		VALUES ($1,$2,$3,$4,$5,$6,$7,'http','edge','managed','single','edge',$8,$9,'{1.1.1.1}',1)`,
		edgeOrg, edgeProject, edgeEnv, edgeApp, edgeService, edgeRoute, acmeHost, edgeGroup, cfAccount)
	db.txExec(tx, `INSERT INTO host_reservations VALUES ($1,$2,$3,$4,'route',1)`, acmeHost, edgeInstall, edgeOrg, edgeRoute)
	db.txExec(tx, `INSERT INTO route_groups VALUES ($1,$2,$3,$4,$5)`, edgeOrg, edgeProject, edgeEnv, edgeRoute, edgeGroup)
	marker, err := providers.DNSOwnerMarker(routeID(edgeInstall), routeID(edgeRoute))
	check(t, err)
	db.txExec(tx, `INSERT INTO dns_records (org_id,route_id,account_id,zone_id,remote_record_id,record_type,owner_mark,desired_value,phase)
		VALUES ($1,$2,$3,$4,$5,'A',$6,'1.1.1.1','Verified')`, edgeOrg, edgeRoute, cfAccount, cfZone, cfOldRecord, marker)
	check(t, tx.Commit(db.ctx))
}

func (db *routeDatabase) applyNetworkRoute(action string, input ports.RouteNetworkInput) acceptedRoute {
	t := db.t
	t.Helper()
	op := acceptedRoute{op: randomRouteID(t), plan: randomRouteID(t), generation: int64(input.Generation)}
	field := "routeTransition"
	if action == "planRouteDelete" {
		field = "routeCleanup"
	}
	raw, err := json.Marshal(map[string]ports.RouteNetworkInput{field: input})
	check(t, err)
	op.digest = routePlanDigest(op.plan, raw)
	tx, err := db.api.Begin(db.ctx)
	check(t, err)
	defer func() { _ = tx.Rollback(context.WithoutCancel(db.ctx)) }()
	db.applyRouteOperation(tx, op, action, raw)
	if action == "planRouteSet" {
		db.txExec(tx, `UPDATE routes SET pending_operation_id=$3, route_generation=$4, pending_change='exposure-change',
			pending_exposure_mode=CASE exposure_mode WHEN 'edge' THEN 'tunnel' ELSE 'edge' END,
			pending_tunnel_id=CASE exposure_mode WHEN 'edge' THEN $5::uuid END,
			pending_account_id=CASE WHEN exposure_mode='edge' OR dns_mode='managed' THEN $6::uuid END
			WHERE org_id=$1 AND id=$2`,
			edgeOrg, edgeRoute, op.op, op.generation, cfTunnel, cfAccount)
	} else {
		db.txExec(tx, `UPDATE routes SET pending_operation_id=$3,route_generation=$4,pending_change='delete'
			WHERE org_id=$1 AND id=$2`, edgeOrg, edgeRoute, op.op, op.generation)
	}
	db.enqueueAcceptedRoute(tx, op)
	check(t, tx.Commit(db.ctx))
	return op
}

func (db *routeDatabase) waitNetwork(op acceptedRoute, exposure, tls string, events int) {
	t := db.t
	t.Helper()
	var phase, mode string
	err := wait.PollUntilContextTimeout(db.ctx, 100*time.Millisecond, 30*time.Second, true, func(ctx context.Context) (bool, error) {
		var seen int64
		var termination string
		var pending bool
		err := db.admin.QueryRow(ctx, `SELECT o.phase,r.exposure_mode,r.observed_generation::bigint,coalesce(r.tls_termination,''),r.pending_change IS NOT NULL
			FROM operations o JOIN routes r ON (o.org_id,o.subject_id)=(r.org_id,r.id) WHERE o.org_id=$1 AND o.id=$2`, edgeOrg, op.op).
			Scan(&phase, &mode, &seen, &termination, &pending)
		return phase == "Succeeded" && mode == exposure && seen == op.generation && termination == tls && !pending, err
	})
	if err != nil {
		t.Fatalf("전환 단계=%s 노출=%s 작업=%s 오류=%v", phase, mode, op.op, err)
	}
	var progress int
	check(t, db.admin.QueryRow(db.ctx, `SELECT count(*) FROM domain_events WHERE org_id=$1
		AND source=$2 AND event_type='example.codename.route.network-transition'`, edgeOrg, "operations/"+op.op.String()).Scan(&progress))
	if progress != events {
		t.Fatalf("승인 작업의 영속 단계 수=%d 기대=%d", progress, events)
	}
}

type networkPaths struct {
	mu       sync.Mutex
	prepared []providers.Exposure
	retired  []providers.Exposure
}

func (p *networkPaths) Prepare(_ context.Context, _ ports.ApprovedStepRef, _ ports.RouteNetworkWork, exposure providers.Exposure) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.prepared = append(p.prepared, exposure)
	return nil
}

func (*networkPaths) Probe(context.Context, ports.ApprovedStepRef, ports.RouteNetworkWork, providers.Exposure) error {
	return nil
}

func (p *networkPaths) Retire(_ context.Context, _ ports.ApprovedStepRef, _ ports.RouteNetworkWork, exposure providers.Exposure) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.retired = append(p.retired, exposure)
	return nil
}

func (p *networkPaths) assert(t *testing.T, prepared, retired []providers.Exposure) {
	t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	if !slices.Equal(p.prepared, prepared) || !slices.Equal(p.retired, retired) {
		t.Fatalf("준비=%v 회수=%v", p.prepared, p.retired)
	}
}

type routeCloudflareMock struct {
	db      *routeDatabase
	mu      sync.Mutex
	records []map[string]any
	batches int
}

func newRouteCloudflareMock(db *routeDatabase) *routeCloudflareMock {
	db.t.Helper()
	marker, err := providers.DNSOwnerMarker(routeID(edgeInstall), routeID(edgeRoute))
	check(db.t, err)
	return &routeCloudflareMock{db: db, records: []map[string]any{{
		"id": cfOldRecord, "type": "A", "name": acmeHost, "content": "1.1.1.1", "ttl": 2, "comment": marker, "proxied": false,
	}}}
}

func (p *routeCloudflareMock) open(_ context.Context, _ ports.ApprovedStepRef, w ports.RouteNetworkWork) (cloudflare.DNS, func(), error) {
	var zone ports.ZoneRef
	_, err := hex.Decode(zone[:], []byte(w.Input.Zone))
	if err != nil {
		return cloudflare.DNS{}, nil, err
	}
	token := secretvalue.New([]byte("route-network-fixture"))
	adapter, err := cloudflare.New(p, cloudflare.Scope{InstallationID: routeID(edgeInstall), Account: ports.ProviderAccountRef(w.Account),
		AccountID: w.ProviderAccount, Zone: zone, ZoneID: w.Input.Zone}, token)
	if err != nil {
		token.Destroy()
		return cloudflare.DNS{}, nil, err
	}
	return adapter.DNS(), token.Destroy, nil
}

func (p *routeCloudflareMock) Do(_ context.Context, _ egress.ApprovedDestination, req egress.BoundedRequest) (egress.BoundedResponse, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	var result any
	switch {
	case strings.HasSuffix(req.URL, "/zones/"+cfZone):
		result = map[string]any{"id": cfZone, "name": "r5b.test", "account": map[string]string{"id": cfAccountID}}
	case strings.HasSuffix(req.URL, "/tokens/verify"):
		result = map[string]string{"id": cfAccountID, "status": "active"}
	case strings.HasSuffix(req.URL, "/tokens/"+cfAccountID):
		result = map[string]any{"id": cfAccountID, "status": "active", "policies": []map[string]any{{
			"effect": "allow", "permission_groups": []map[string]string{{"name": "DNS Write"}},
			"resources": map[string]string{"com.cloudflare.api.account.zone." + cfZone: "*"},
		}}}
	case req.Method == http.MethodGet && strings.Contains(req.URL, "/dns_records?"):
		result = p.records
	case req.Method == http.MethodPost && strings.HasSuffix(req.URL, "/dns_records/batch"):
		var approved bool
		err := p.db.admin.QueryRow(p.db.ctx, `SELECT EXISTS (
			SELECT FROM routes r JOIN operation_steps s ON (s.org_id,s.operation_id)=(r.org_id,r.pending_operation_id)
			WHERE r.id=$1 AND s.step_no=1 AND s.provider_attempt=s.attempt AND s.provider_attempt_started_at IS NOT NULL)`,
			edgeRoute).Scan(&approved)
		if err != nil || !approved {
			p.db.t.Error("Cloudflare DNS batch reached the provider without a committed attempt")
			return egress.BoundedResponse{}, errors.New("missing route provider attempt")
		}
		return p.batch(req.Body)
	default:
		return egress.BoundedResponse{}, fmt.Errorf("unexpected Cloudflare operation: %s", req.Method)
	}
	return routeCloudflareReply(result)
}

func (p *routeCloudflareMock) batch(body []byte) (egress.BoundedResponse, error) {
	var payload struct {
		Deletes []map[string]any
		Posts   []map[string]any
	}
	if json.Unmarshal(body, &payload) != nil || len(payload.Deletes) != 1 || len(p.records) != 1 ||
		payload.Deletes[0]["id"] != p.records[0]["id"] || len(payload.Posts) > 1 {
		return egress.BoundedResponse{Status: http.StatusConflict}, nil
	}
	p.batches++
	p.records = payload.Posts
	if len(p.records) == 1 {
		p.records[0]["id"] = cfNewRecord
	}
	return routeCloudflareReply(map[string]any{})
}

func routeCloudflareReply(value any) (egress.BoundedResponse, error) {
	if value == nil {
		value = []any{}
	}
	body, err := json.Marshal(map[string]any{"success": true, "result": value})
	return egress.BoundedResponse{Status: http.StatusOK, Body: body}, err
}

func (p *routeCloudflareMock) assertBatches(t *testing.T, batches, remaining int) {
	t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.batches != batches || len(p.records) != remaining {
		t.Fatalf("Cloudflare 배치=%d 레코드=%d", p.batches, len(p.records))
	}
}
