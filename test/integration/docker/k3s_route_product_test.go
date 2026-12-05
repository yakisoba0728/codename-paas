//go:build integration

package docker_test

import (
	"os"
	"slices"
	"time"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	gateway "sigs.k8s.io/gateway-api/apis/v1"
	gatewayclient "sigs.k8s.io/gateway-api/pkg/client/clientset/versioned"
)

const (
	k3sGroup        = "00000000-0000-4000-8000-0000000001c3"
	k3sRoute        = "00000000-0000-4000-8000-0000000001b8"
	k3sOutsideRoute = "00000000-0000-4000-8000-0000000001b9"
)

// seedK3sRoute records an approved manual-DNS route at generation 1, as the
// Docker product tests do, so the plan skips the TXT ownership proof.
func (lab *k3sLab) seedK3sRoute(route, name, host string) {
	lab.t.Helper()
	lab.sql(`WITH reserved AS (
    INSERT INTO host_reservations(host, installation_id, org_id, route_id, reservation_kind, reservation_generation)
    VALUES ($1,$2,$3,$4,'route',1)
)
INSERT INTO routes(org_id,project_id,environment_id,application_id,service_id,id,name,host,port_name,
    exposure_mode,dns_mode,routing_mode,selected_group_id)
SELECT org_id,project_id,environment_id,application_id,service_id,$4,$6,$1,'http','edge','manual','single',group_id
FROM placements WHERE application_id=$5`, host, r2Installation, r2Org, route, k3sApp, name)
}

// k3sRouteRequest is a product route on the cluster group's placement.
func k3sRouteRequest(name, host string, generation uint64) r2Config {
	return r2Config{"name": name, "baseGeneration": generation, "spec": r2Config{
		"host": host, "applicationRef": k3sApp, "service": "web", "port": "http",
		"exposure": r2Config{"mode": "edge"}, "dns": r2Config{"mode": "manual"},
		"routing": r2Config{"mode": "single", "groupRefs": []string{k3sGroup}},
	}}
}

// applyK3sRoutePlan plans and applies one route change in the unprotected
// environment and returns the route operation.
func (lab *k3sLab) applyK3sRoutePlan(api r4REST, path string, body r2Config) (server.ChangePlan, string) {
	lab.t.Helper()
	lab.sql("UPDATE environments SET protected=false WHERE id='00000000-0000-4000-8000-0000000000a3'")
	defer lab.sql("UPDATE environments SET protected=true WHERE id='00000000-0000-4000-8000-0000000000a3'")
	lab.waitFreshClusterVerification()
	plan := api.plan(path, body)
	return plan, api.apply(plan).Metadata.Uid.String()
}

func (lab *k3sLab) waitK3sRoutePhase(operation string, want ...string) string {
	lab.t.Helper()
	var phase string
	lab.wait("route operation "+operation+" reaches "+want[0], 2*time.Minute, func() bool {
		lab.query("SELECT phase::text FROM operations WHERE id=$1", &phase, operation)
		return slices.Contains(want, phase)
	})
	return phase
}

func (lab *k3sLab) gatewayRoutes() gatewayclient.Interface {
	lab.t.Helper()
	cfg, _, err := testkit.OpenK3s(os.Getenv("KUBECONFIG"))
	check(lab.t, err)
	return must(gatewayclient.NewForConfig(cfg))
}

// ownedHTTPRoutes lists the HTTPRoutes the connector made for the route.
func (lab *k3sLab) ownedHTTPRoutes(route string) []gateway.HTTPRoute {
	lab.t.Helper()
	list := must(lab.gatewayRoutes().GatewayV1().HTTPRoutes(lab.namespace).List(lab.ctx,
		meta.ListOptions{LabelSelector: "codename.example/resource=" + route}))
	return list.Items
}

// planK3sProductRoute is T-KR1 on the product path: the API plans a Gateway
// route on the cluster group, the worker and signer issue it to the cluster
// connector, which writes one HTTPRoute on the signed parent and the Gateway
// accepts it. The connector's confirmation probes the public host with public
// DNS and roots, which the disposable lab does not have, so its receipt may be
// E-RUN-002 here; the k3s conformance suite confirms with the lab probe.
func (lab *k3sLab) planK3sProductRoute(api r4REST, target, agent work.ID) string {
	lab.t.Helper()
	lab.seedK3sRoute(k3sRoute, "k3s-route", s3GatewayHostname)
	plan, operation := lab.applyK3sRoutePlan(api, r4RESTEnv+"/routes/plan", k3sRouteRequest("k3s-route", s3GatewayHostname, 1))
	route := work.ID(plan.Spec.SubjectRef.Uid).String()
	if route != k3sRoute {
		lab.t.Fatalf("the route plan names %s", route)
	}
	phase := lab.waitK3sRoutePhase(operation, "Succeeded", "Failed")
	var raw []byte
	var role, resource string
	check(lab.t, lab.r2Fixture.admin.QueryRow(lab.ctx, `SELECT i.canonical_input,i.role::text,i.resource_id::text FROM step_signing_intents i
JOIN signed_envelopes e USING (org_id,operation_id,step_no,sequence_no)
WHERE i.operation_id=$1 AND i.authorized_action='ApplyRoute' AND i.target_id=$2 AND i.agent_id=$3`,
		operation, target.String(), agent.String()).Scan(&raw, &role, &resource))
	signed := must(agentwire.DecodeEnvelopeInput(raw)).GetApplyRoute()
	backends := signed.GetBackends()
	if role != "cluster-connector" || resource != route || signed.GetRouteId() != route || signed.GetNamespace() != lab.namespace || signed.GetGatewayName() != "r3b-gateway" ||
		signed.GetGatewayNamespace() != lab.gateway || signed.GetGatewayListener() != "websecure" || len(backends) != 1 ||
		backends[0].GetUid() != k3sService || backends[0].GetPortName() != "http" || backends[0].GetPort() != 0 {
		lab.t.Fatalf("the signed Gateway route does not bind the approved values: role=%s resource=%s %v", role, resource, signed)
	}
	routes := lab.ownedHTTPRoutes(route)
	if len(routes) != 1 || routes[0].Name != "cn-"+route || len(routes[0].Spec.ParentRefs) != 1 ||
		string(routes[0].Spec.ParentRefs[0].Name) != "r3b-gateway" || string(*routes[0].Spec.ParentRefs[0].Namespace) != lab.gateway ||
		string(*routes[0].Spec.ParentRefs[0].SectionName) != "websecure" || len(routes[0].Spec.Hostnames) != 1 ||
		routes[0].Spec.Hostnames[0] != s3GatewayHostname ||
		string(routes[0].Spec.Rules[0].BackendRefs[0].Name) != "cn-"+k3sService || *routes[0].Spec.Rules[0].BackendRefs[0].Port != 80 {
		lab.t.Fatalf("the connector did not write the signed HTTPRoute: %+v", routes)
	}
	lab.wait("the Gateway accepts the connector's HTTPRoute on the signed listener", time.Minute, func() bool {
		routes = lab.ownedHTTPRoutes(route)
		return len(routes) == 1 && slices.ContainsFunc(routes[0].Status.Parents, func(parent gateway.RouteParentStatus) bool {
			return parent.ParentRef.SectionName != nil && *parent.ParentRef.SectionName == "websecure" &&
				apimeta.IsStatusConditionTrue(parent.Conditions, string(gateway.RouteConditionAccepted)) &&
				apimeta.IsStatusConditionTrue(parent.Conditions, string(gateway.RouteConditionResolvedRefs))
		})
	})
	var receipt string
	lab.query(`SELECT coalesce(string_agg(phase||':'||coalesce(result_code,''),',' ORDER BY committed_at),'') FROM work_receipts
WHERE operation_id=$1 AND phase<>'Accepted'`, &receipt, operation)
	if phase == "Failed" && receipt != "Rejected:E-RUN-002" {
		lab.t.Fatalf("the K route failed with %s", receipt)
	}
	lab.t.Logf("T-KR1 제품 경로: 계획 201 -> 적용 202 -> signer(cluster-connector) 서명 -> 커넥터 HTTPRoute %s, Gateway Accepted·ResolvedRefs, 작업 %s(%s)",
		routes[0].Name, phase, receipt)
	return route
}

// assertK3sOutsideListener is T-KR7(b) on the product path: when the operator
// narrows the listener after the plan, the connector refuses the issued route
// in applyVerified and writes no HTTPRoute.
func (lab *k3sLab) assertK3sOutsideListener(api r4REST) string {
	lab.t.Helper()
	lab.seedK3sRoute(k3sOutsideRoute, "k3s-outside", s3GatewayHostname)
	lab.sql("UPDATE environments SET protected=false WHERE id='00000000-0000-4000-8000-0000000000a3'")
	lab.waitFreshClusterVerification()
	plan := api.plan(r4RESTEnv+"/routes/plan", k3sRouteRequest("k3s-outside", s3GatewayHostname, 1))
	restore := lab.narrowListener("narrowed.r3b.test")
	operation := api.apply(plan).Metadata.Uid.String()
	lab.sql("UPDATE environments SET protected=true WHERE id='00000000-0000-4000-8000-0000000000a3'")
	route := work.ID(plan.Spec.SubjectRef.Uid).String()
	phase := lab.waitK3sRoutePhase(operation, "Failed", "PartiallyApplied", "Held", "Succeeded")
	var rejected bool
	lab.query(`SELECT EXISTS (SELECT FROM work_receipts WHERE operation_id=$1 AND phase='Rejected' AND result_code='E-RUN-002')`, &rejected, operation)
	if phase == "Succeeded" || !rejected || len(lab.ownedHTTPRoutes(route)) != 0 {
		lab.t.Fatalf("a route outside the narrowed listener was applied: phase=%s rejected=%v", phase, rejected)
	}
	restore()
	lab.t.Logf("T-KR7(b) 제품 경로: 계획 뒤 listener를 좁히면 커넥터가 applyVerified에서 E-RUN-002로 거부, HTTPRoute 0, 작업 %s", phase)
	return route
}

// waitFreshClusterVerification waits for the connector's signed cluster
// verification that K route plans require. A long connector apply, such as a
// route confirmation, delays the next one.
func (lab *k3sLab) waitFreshClusterVerification() {
	lab.t.Helper()
	lab.wait("a fresh signed cluster verification", 90*time.Second, func() bool {
		var fresh bool
		lab.query(`SELECT EXISTS (SELECT FROM agent_progress_checkpoints p JOIN agents a ON (a.org_id,a.id)=(p.org_id,p.agent_id)
WHERE a.revoked_at IS NULL AND p.cluster_binding_capability IS NOT NULL AND p.cluster_verified_at>now()-interval '15 seconds')`, &fresh)
		return fresh
	})
}

// narrowListener sets the websecure listener hostname as an operator would and
// returns the restore of the approved hostname.
func (lab *k3sLab) narrowListener(host string) func() {
	lab.t.Helper()
	gateways := lab.gatewayRoutes().GatewayV1().Gateways(lab.gateway)
	set := func(host string) {
		current := must(gateways.Get(lab.ctx, "r3b-gateway", meta.GetOptions{}))
		for i := range current.Spec.Listeners {
			if current.Spec.Listeners[i].Name == "websecure" {
				current.Spec.Listeners[i].Hostname = new(gateway.Hostname(host))
			}
		}
		updated := must(gateways.Update(lab.ctx, current, meta.UpdateOptions{}))
		lab.wait("the Gateway programs listener host "+host, time.Minute, func() bool {
			got := must(gateways.Get(lab.ctx, "r3b-gateway", meta.GetOptions{}))
			condition := apimeta.FindStatusCondition(got.Status.Conditions, string(gateway.GatewayConditionProgrammed))
			return condition != nil && condition.Status == meta.ConditionTrue && condition.ObservedGeneration >= updated.Generation
		})
	}
	set(host)
	return func() { set(s3GatewayHostname) }
}

// deleteK3sProductRoute is T-KR4: a signed removal deletes the HTTPRoute and
// the API finalization removes the route and its reservation.
func (lab *k3sLab) deleteK3sProductRoute(api r4REST, route string, generation uint64) {
	lab.t.Helper()
	_, operation := lab.applyK3sRoutePlan(api, r4RESTEnv+"/routes/"+route+"/delete/plan", r2Config{"baseGeneration": generation})
	lab.waitK3sRoutePhase(operation, "Succeeded")
	var signed, rows int
	lab.query(`SELECT count(*) FROM step_signing_intents i JOIN signed_envelopes e USING (org_id,operation_id,step_no,sequence_no)
WHERE i.operation_id=$1 AND i.authorized_action='ApplyRoute'`, &signed, operation)
	lab.query(`SELECT (SELECT count(*) FROM routes WHERE id=$1)+(SELECT count(*) FROM host_reservations WHERE route_id=$1)`, &rows, route)
	if signed != 1 || rows != 0 || len(lab.ownedHTTPRoutes(route)) != 0 {
		lab.t.Fatalf("route %s removal: %d signed removals, %d rows left, HTTPRoutes %v", route, signed, rows, lab.ownedHTTPRoutes(route))
	}
	lab.t.Logf("T-KR4 제품 경로: 서명된 제거 봉투가 HTTPRoute를 지우고 마무리가 라우트·예약을 지움 (%s)", route)
}

func routeGeneration(api r4REST, route string) uint64 {
	api.f.t.Helper()
	var generation int64
	api.f.query("SELECT route_generation FROM routes WHERE id=$1", &generation, route)
	return uint64(generation)
}
