//go:build integration

package docker_test

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"testing"
	"time"

	apimeta "k8s.io/apimachinery/pkg/api/meta"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	gateway "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/codename-dev/codename/internal/adapters/network"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/transport/egress/probe"
)

// k3sGatewayProbe is the lab's data-path probe for the in-process connector.
// It checks what the product probe checks, through the same network.Prober,
// but its HTTPS transport sends the approved Host and SNI to the disposable
// Gateway's published port and trusts the Gateway CA, where the product
// resolves public DNS and uses system trust. As the product Kubernetes
// connector does, it does not expect a revision header.
type k3sGatewayProbe struct{ *network.Prober }

func (p k3sGatewayProbe) ProbePublic(ctx context.Context, host runtime.ApprovedHostname, expect runtime.ExpectedService) (runtime.PublicProbe, error) {
	expect.Revision = runtime.ID{}
	return p.Prober.ProbePublic(ctx, host, expect)
}

func newK3sGatewayProbe(t *testing.T) runtime.DataPlaneProbe {
	t.Helper()
	roots := x509.NewCertPool()
	port := os.Getenv("R3B_PORT")
	if !roots.AppendCertsFromPEM([]byte(os.Getenv("R3B_CA"))) || port == "" {
		t.Fatal("the disposable Gateway CA or port is missing")
	}
	address := net.JoinHostPort("127.0.0.1", port)
	prober, err := network.New(probe.PrivateTCP, func(ctx context.Context, host runtime.ApprovedHostname, expect runtime.ExpectedService) (runtime.PublicProbe, error) {
		transport := &http.Transport{
			DisableKeepAlives: true,
			TLSClientConfig:   &tls.Config{ServerName: string(host), RootCAs: roots, MinVersion: tls.VersionTLS12},
		}
		defer transport.CloseIdleConnections()
		client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, (&url.URL{Scheme: "https", Host: address, Path: expect.Path}).String(), nil)
		if err != nil {
			return runtime.PublicProbe{}, err
		}
		request.Host = string(host)
		response, err := client.Do(request)
		if err != nil {
			return runtime.PublicProbe{}, err
		}
		_ = response.Body.Close()
		result := runtime.PublicProbe{Connectivity: runtime.Connectivity{Reachable: true}, TLSValid: true, StatusCode: response.StatusCode}
		// As the product probe does, report the leaf whose chain and name the handshake verified for the host.
		if state := response.TLS; state != nil && len(state.VerifiedChains) != 0 && state.ServerName == string(host) {
			leaf := state.PeerCertificates[0]
			result.Certificate = &runtime.ServingCertificate{LeafSHA256: sha256.Sum256(leaf.Raw), NotAfter: leaf.NotAfter.UTC(), ServerName: host}
		}
		return result, nil
	})
	check(t, err)
	return k3sGatewayProbe{prober}
}

// confirmK3sRouteReady is T-KR1 on the product path to its end: the plan
// issues one signed ApplyRoute to the cluster connector, the connector writes
// the HTTPRoute on the signed listener, the Gateway accepts it, the Host/SNI
// probe confirms the host, and the Apply Succeeds with the route Ready at its
// generation.
func (lab *k3sLab) confirmK3sRouteReady(api r4REST, revision string) string {
	lab.t.Helper()
	lab.seedK3sRoute(k3sRoute, "k3s-route", s3GatewayHostname)
	plan, operation := lab.applyK3sRoutePlan(api, r4RESTEnv+"/routes/plan", k3sRouteRequest("k3s-route", s3GatewayHostname, 1))
	route := work.ID(plan.Spec.SubjectRef.Uid).String()
	if route != k3sRoute {
		lab.t.Fatalf("the route plan names %s", route)
	}
	phase := lab.waitK3sRoutePhase(operation, "Succeeded", "Failed", "PartiallyApplied", "Held", "Cancelled")
	var receipts string
	lab.query(`SELECT coalesce(string_agg(phase||':'||coalesce(result_code,''),',' ORDER BY committed_at),'') FROM work_receipts
WHERE operation_id=$1 AND phase<>'Accepted'`, &receipts, operation)
	if phase != "Succeeded" || receipts != "Completed:" {
		lab.t.Fatalf("the confirmed K route Apply ended %s with receipts %s\n%s", phase, receipts, lab.progress())
	}
	lab.assertSignedK3sRoute(operation, route, r2ID(k3sTarget), r2ID(k3sAgent))
	var routes []gateway.HTTPRoute
	lab.wait("the Gateway accepts the confirmed HTTPRoute", 30*time.Second, func() bool {
		routes = lab.ownedHTTPRoutes(route)
		return len(routes) == 1 && slices.ContainsFunc(routes[0].Status.Parents, func(parent gateway.RouteParentStatus) bool {
			return parent.ParentRef.SectionName != nil && *parent.ParentRef.SectionName == "websecure" &&
				apimeta.IsStatusConditionTrue(parent.Conditions, string(gateway.RouteConditionAccepted)) &&
				apimeta.IsStatusConditionTrue(parent.Conditions, string(gateway.RouteConditionResolvedRefs))
		})
	})
	var view server.Route
	api.call(http.MethodGet, r4RESTEnv+"/routes/"+route, nil, "", http.StatusOK, &view)
	// The API shows a Ready route as Reconciled: observed at its generation,
	// with no pending change, after a probe.
	if view.Status == nil || view.Status.Phase != server.CommonPhaseReconciled || view.Status.RouteGeneration == nil ||
		view.Status.ObservedGeneration != *view.Status.RouteGeneration || view.Status.PendingOperationRef != nil || view.Status.LastProbeAt == nil {
		lab.t.Fatalf("the confirmed K route is not Ready at its generation: %+v", view.Status)
	}
	lab.assertS3GatewayRevision(revision)
	leaf := lab.assertCertManagerRoute()
	lab.t.Logf("E2E-04 K: 제품 라우트 Gateway가 cert-manager 발급 인증서(일련번호 %x, 만료 %s)로 HTTPS·WSS 응답, 승인·Ready CertificateRequest와 Secret이 같은 인증서",
		leaf.SerialNumber, leaf.NotAfter.Format(time.RFC3339))
	lab.t.Logf("T-KR1 제품 경로 종단: 계획 201 -> 적용 202 -> 서명 ApplyRoute -> 커넥터 HTTPRoute %s, Gateway Accepted·ResolvedRefs -> Host/SNI 탐침 확인 -> 작업 Succeeded, 라우트 Ready(API %s, 관측 세대 %d)",
		routes[0].Name, view.Status.Phase, view.Status.ObservedGeneration)
	return route
}

// deleteRevokedK3sRoute is the retired target rule on the product path
// (decision 6, T-KR4): once the cluster's only connector is revoked, a route
// with signed history still plans its deletion (201, not E-RUN-002). The Apply
// closes it without a signed removal: the route and its reservation are
// deleted, the audit leaves the HTTPRoute cleanup to the operator, and the
// HTTPRoute the connector wrote stays until the operator removes it.
func (lab *k3sLab) deleteRevokedK3sRoute(api r4REST, route string) {
	lab.t.Helper()
	lab.sql("UPDATE agents SET revoked_at=now() WHERE id=$1", k3sAgent)
	lab.sql("UPDATE environments SET protected=false WHERE id='00000000-0000-4000-8000-0000000000a3'")
	defer lab.sql("UPDATE environments SET protected=true WHERE id='00000000-0000-4000-8000-0000000000a3'")
	plan := api.plan(r4RESTEnv+"/routes/"+route+"/delete/plan", r2Config{"baseGeneration": routeGeneration(api, route)})
	operation := api.apply(plan).Metadata.Uid.String()
	if phase := lab.waitK3sRoutePhase(operation, "Succeeded", "Failed", "PartiallyApplied", "Held", "Cancelled"); phase != "Succeeded" {
		lab.t.Fatalf("the deletion of a route on a revoked cluster ended %s\n%s", phase, lab.progress())
	}
	var signed, rows, audits int
	lab.query(`SELECT count(*) FROM step_signing_intents WHERE operation_id=$1`, &signed, operation)
	lab.query(`SELECT (SELECT count(*) FROM routes WHERE id=$1)+(SELECT count(*) FROM host_reservations WHERE route_id=$1)
    +(SELECT count(*) FROM route_groups WHERE route_id=$1)`, &rows, route)
	lab.query(`SELECT count(*) FROM audit_events WHERE operation_id=$1 AND action='route.approved-finalized'
    AND safe_fields->>'nodeCleanupRequired'='true' AND safe_fields->>'routeId'=$2`, &audits, operation, route)
	left := lab.ownedHTTPRoutes(route)
	if signed != 0 || rows != 0 || audits != 1 || len(left) != 1 {
		lab.t.Fatalf("the deletion of a route on a revoked cluster: %d signing intents, %d rows left, %d operator cleanup audits, HTTPRoutes %d",
			signed, rows, audits, len(left))
	}
	// The operator removes the HTTPRoute the audit names.
	check(lab.t, lab.gatewayRoutes().GatewayV1().HTTPRoutes(lab.namespace).Delete(lab.ctx, left[0].Name, meta.DeleteOptions{}))
	lab.t.Logf("판정 6 제품 경로: 유일한 커넥터를 폐기한 뒤 서명 이력이 있는 K 라우트 삭제 계획 201 -> 서명 없이 Succeeded, 라우트·예약 삭제, 운영자 정리 감사 1건, HTTPRoute %s는 운영자 몫으로 남음",
		left[0].Name)
}
