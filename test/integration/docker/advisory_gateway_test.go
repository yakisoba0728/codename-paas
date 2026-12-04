//go:build integration

package docker_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/registry/attestation"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/moby/moby/client"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"
	gateway "sigs.k8s.io/gateway-api/apis/v1"
	gatewayclient "sigs.k8s.io/gateway-api/pkg/client/clientset/versioned"
)

const (
	gatewayRouteHost = "route.r3b.test"
	gatewayKubeGroup = "00000000-0000-4000-8000-0000000001c3"
	// gatewayLabWindow keeps the DinD nodes and the database of the lab alive across every cell.
	gatewayLabWindow = 25 * time.Minute
)

// gatewayLab is the product on a disposable k3s Gateway profile and a DinD node: the shipped control-plane roles, the
// enrolled connector and the shipped agent, one application released to a Kubernetes and a Docker placement, and an
// operator HTTPRoute that the profile's Gateway serves for the stable Service.
type gatewayLab struct {
	t        *testing.T
	f        *r2Fixture
	lab      *k3sLab
	engine   *client.Client
	routes   gatewayclient.Interface
	api      r4REST
	intake   postgres.SupplyIntake
	image    work.Digest
	revision work.ID
	path     string
	app      string
	served   []byte
	// supplied is the operation a cell's own release left waiting for supply; it is not issued work.
	supplied string
}

func openGatewayLab(t *testing.T) *gatewayLab {
	t.Helper()
	testkit.WithLiveTimeout(t, gatewayLabWindow)
	// The serving process stops on SIGTERM so that a restart replaces the Pod within the agent's 30-second apply bound
	// instead of waiting out the termination grace period of a PID 1 that ignores the signal.
	f, lab, engine, image := d035MixedFixtureServing(t, []string{"/bin/sh", "-c",
		`trap 'kill "$server"; exit 0' TERM; /bin/httpd -f -p 8080 -h /data & server=$!; wait "$server"`})
	f.startAgent(strings.TrimPrefix(engine.DaemonHost(), "unix://"))
	api, intake, key := f.startR4REST(image)
	app, path := d035MixedApplication(api, image)
	op := api.apply(api.plan(path+"/releases/plan", r2Config{
		"baseGeneration": app.Metadata.Generation, "oci": r2Config{"digest": "sha256:" + image.String()},
		"placementRefs": []string{d035KPlacement, d035DPlacement},
	}))
	revision := api.finalizeOCI(op, intake, key, image)
	f.waitR4Rollout(op.Metadata.Uid.String())
	d035AssertWorkloads(t, lab, engine, revision, image)
	cfg, _, err := testkit.OpenK3s(os.Getenv("KUBECONFIG"))
	check(t, err)
	g := &gatewayLab{t: t, f: f, lab: lab, engine: engine, routes: must(gatewayclient.NewForConfig(cfg)), api: api,
		intake: intake, image: image, revision: revision, path: path, app: work.ID(app.Metadata.Uid).String()}
	g.publishRoute()
	g.served = g.serve(gatewayRouteHost, http.StatusOK)
	t.Logf("K Gateway 제품 배포: 리비전 %s, 운영자 HTTPRoute %s가 안정 Service를 서빙", revision, gatewayRouteHost)
	return g
}

// stableService is the Service the connector keeps for the placement's serving revision.
func (g *gatewayLab) stableService() string {
	g.t.Helper()
	services := must(g.lab.admin.CoreV1().Services(g.lab.namespace).List(g.lab.ctx, meta.ListOptions{}))
	var stable []string
	for _, service := range services.Items {
		if strings.HasPrefix(service.Name, "cn-") && service.Spec.Selector[k3sRevision] == g.revision.String() {
			stable = append(stable, service.Name)
		}
	}
	if len(stable) != 1 {
		g.t.Fatalf("stable Services of revision %s: %v", g.revision, stable)
	}
	return stable[0]
}

// publishRoute is the operator's HTTPRoute of the v0.1 Gateway profile: the product shifts the Service behind it.
func (g *gatewayLab) publishRoute() {
	g.t.Helper()
	service := must(g.lab.admin.CoreV1().Services(g.lab.namespace).Get(g.lab.ctx, g.stableService(), meta.GetOptions{}))
	if len(service.Spec.Ports) != 1 {
		g.t.Fatalf("stable Service ports: %+v", service.Spec.Ports)
	}
	_, err := g.routes.GatewayV1().HTTPRoutes(g.lab.namespace).Create(g.lab.ctx, &gateway.HTTPRoute{
		ObjectMeta: meta.ObjectMeta{Name: "advisory-stable-service"},
		Spec: gateway.HTTPRouteSpec{
			CommonRouteSpec: gateway.CommonRouteSpec{ParentRefs: []gateway.ParentReference{{
				Name: "r3b-gateway", Namespace: new(gateway.Namespace(g.lab.gateway)), SectionName: new(gateway.SectionName("websecure")),
			}}},
			Hostnames: []gateway.Hostname{gatewayRouteHost},
			Rules: []gateway.HTTPRouteRule{{BackendRefs: []gateway.HTTPBackendRef{{
				BackendRef: gateway.BackendRef{BackendObjectReference: gateway.BackendObjectReference{
					Name: gateway.ObjectName(service.Name), Port: new(gateway.PortNumber(service.Spec.Ports[0].Port)),
				}},
			}}}},
		},
	}, meta.CreateOptions{})
	check(g.t, err)
}

// serve requests / from the profile's Gateway for host and waits for status, returning the body.
func (g *gatewayLab) serve(host string, status int) []byte {
	g.t.Helper()
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(os.Getenv("R3B_CA"))) {
		g.t.Fatal("the disposable Gateway CA is missing")
	}
	transport := &http.Transport{DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{ServerName: gatewayRouteHost, RootCAs: roots, MinVersion: tls.VersionTLS12}}
	defer transport.CloseIdleConnections()
	httpClient := &http.Client{Timeout: 2 * time.Second, Transport: transport}
	var body []byte
	var observed int
	var last error
	if err := wait.PollUntilContextTimeout(g.lab.ctx, 250*time.Millisecond, 30*time.Second, true, func(ctx context.Context) (bool, error) {
		req := must(http.NewRequestWithContext(ctx, http.MethodGet, "https://127.0.0.1:"+os.Getenv("R3B_PORT")+"/", nil))
		req.Host = host
		response, err := httpClient.Do(req)
		if last = err; err != nil {
			return false, nil
		}
		defer func() { _ = response.Body.Close() }()
		observed = response.StatusCode
		body, err = io.ReadAll(io.LimitReader(response.Body, 8192))
		return observed == status, err
	}); err != nil {
		g.t.Fatalf("Gateway answered %s with %d, want %d: %v %v", host, observed, status, last, err)
	}
	return body
}

func (g *gatewayLab) pods() []string {
	g.t.Helper()
	list := must(g.lab.admin.CoreV1().Pods(g.lab.namespace).List(g.lab.ctx, meta.ListOptions{LabelSelector: k3sRevision + "=" + g.revision.String()}))
	var pods []string
	for _, pod := range list.Items {
		if pod.DeletionTimestamp == nil {
			pods = append(pods, pod.Name+" "+string(pod.UID))
		}
	}
	slices.Sort(pods)
	return pods
}

// within reports the lab's failures to the running cell until it ends.
func (g *gatewayLab) within(t *testing.T) {
	parent, fixture := g.t, g.f.t
	g.t, g.f.t = t, t
	t.Cleanup(func() { g.t, g.f.t = parent, fixture })
}

// issue is the K control of every case: the product signs a restart for the Kubernetes placement, the connector
// applies it and the cluster replaces the serving Pod.
func (g *gatewayLab) issue(t *testing.T) {
	t.Helper()
	g.f.waitWithin(60*time.Second, "a writable connector restart lease", func() bool {
		var valid bool
		g.f.query(`SELECT coalesce((SELECT bool_or(c.restart_capable AND c.docker_workload_lease_until>statement_timestamp())
FROM agent_progress_checkpoints c JOIN agents a ON (a.org_id,a.id)=(c.org_id,c.agent_id)
JOIN placement_group_targets p ON p.target_id=a.target_id WHERE p.group_id=$1),false)`, &valid, gatewayKubeGroup)
		return valid
	})
	before := g.pods()
	var app server.Application
	g.api.call(http.MethodGet, g.path, nil, "", http.StatusOK, &app)
	op := g.api.apply(g.api.plan(g.path+"/restart/plan", r2Config{
		"baseGeneration": app.Metadata.Generation, "placementRef": d035KPlacement,
	}))
	operation := work.ID(op.Metadata.Uid).String()
	g.f.waitR4Rollout(operation)
	var signed int
	g.f.query(`SELECT count(*) FROM step_signing_intents i JOIN signed_envelopes e USING (org_id, operation_id, step_no, sequence_no)
JOIN placement_group_targets p ON p.target_id=i.target_id WHERE i.operation_id=$1 AND i.authorized_action='EnsureRevision' AND p.group_id=$2`,
		&signed, operation, gatewayKubeGroup)
	after := g.pods()
	if signed == 0 || len(after) != 1 || slices.Equal(before, after) {
		t.Fatalf("product restart %s: signed Kubernetes work %d, Pods %v -> %v", operation, signed, before, after)
	}
	g.serve(gatewayRouteHost, http.StatusOK)
	t.Logf("K Gateway 제품 발급: 재시작 %s 서명 작업 %d건, 서빙 Pod %s -> %s", operation, signed, before, after)
}

// snapshot is what a refused request must leave as it was: the connector's and the operator's objects in both
// namespaces, the workload containers of the Docker placement, and every operation, signing intent, signed envelope
// and receipt of the installation.
func (g *gatewayLab) snapshot() []string {
	g.t.Helper()
	ctx, ns := g.lab.ctx, g.lab.namespace
	var state []string
	for _, item := range must(g.lab.admin.AppsV1().Deployments(ns).List(ctx, meta.ListOptions{})).Items {
		state = append(state, fmt.Sprintf("deployment %s %s %d %v", item.Name, item.UID, item.Generation, item.Spec.Template.Labels))
	}
	for _, item := range must(g.lab.admin.CoreV1().Services(ns).List(ctx, meta.ListOptions{})).Items {
		ports := must(json.Marshal(item.Spec.Ports))
		state = append(state, fmt.Sprintf("service %s %s %v %s", item.Name, item.UID, item.Spec.Selector, ports))
	}
	for _, item := range must(g.lab.admin.CoreV1().Pods(ns).List(ctx, meta.ListOptions{})).Items {
		if item.DeletionTimestamp == nil {
			state = append(state, fmt.Sprintf("pod %s %s %s", item.Name, item.UID, item.Spec.Containers[0].Image))
		}
	}
	for _, namespace := range []string{ns, g.lab.gateway} {
		for _, item := range must(g.routes.GatewayV1().HTTPRoutes(namespace).List(ctx, meta.ListOptions{})).Items {
			spec := must(json.Marshal(item.Spec))
			state = append(state, fmt.Sprintf("httproute %s/%s %s %d %s", namespace, item.Name, item.UID, item.Generation, spec))
		}
	}
	for _, item := range r4WorkloadContainers(g.t, g.engine) {
		state = append(state, fmt.Sprintf("container %s %s %s", item.ID, item.State, item.Image))
	}
	var counts string
	g.f.query(`SELECT (SELECT count(*) FROM operations WHERE id::text <> $1) || ' ' || (SELECT count(*) FROM step_signing_intents) || ' ' ||
(SELECT count(*) FROM signed_envelopes) || ' ' || (SELECT count(*) FROM work_receipts)`, &counts, g.supplied)
	state = append(state, "issuance "+counts)
	slices.Sort(state)
	return state
}

// refuse sends a request the product must refuse and returns the problem code.
func (g *gatewayLab) refuse(t *testing.T, label, path string, body r2Config, status int, code string) {
	t.Helper()
	var problem server.Problem
	g.api.call(http.MethodPost, path, body, "", status, &problem)
	if problem.Code != code {
		t.Fatalf("%s: problem %s, want %s", label, problem.Code, code)
	}
	t.Logf("제품 거부: %s -> HTTP %d %s", label, status, code)
}

func (g *gatewayLab) route(change func(spec r2Config)) r2Config {
	spec := r2Config{"host": gatewayRouteHost, "applicationRef": g.app, "service": "web", "port": "http",
		"exposure": r2Config{"mode": "edge"}, "dns": r2Config{"mode": "manual"},
		"routing": r2Config{"mode": "single", "groupRefs": []string{gatewayKubeGroup}}}
	change(spec)
	return r2Config{"name": "advisory-" + strings.ToLower(must((id.Random{}).New()).String()[:8]), "baseGeneration": 0, "spec": spec}
}

func (g *gatewayLab) refuseRoute(t *testing.T, label string, change func(spec r2Config), status int, code string) {
	t.Helper()
	g.refuse(t, label, r4RESTEnv+"/routes/plan", g.route(change), status, code)
}

func (g *gatewayLab) refuseRelease(t *testing.T, label string, change func(body r2Config), status int, code string) {
	t.Helper()
	var app server.Application
	g.api.call(http.MethodGet, g.path, nil, "", http.StatusOK, &app)
	body := r2Config{"baseGeneration": app.Metadata.Generation, "oci": r2Config{"digest": "sha256:" + g.image.String()},
		"placementRefs": []string{d035KPlacement}}
	change(body)
	g.refuse(t, label, g.path+"/releases/plan", body, status, code)
}

func hostChange(host string) func(r2Config) { return func(spec r2Config) { spec["host"] = host } }

// gatewayAdvisory is one D·K Gateway cell: d refuses the advisory on the Docker runtime and records its effect, k
// sends the advisory's request to the product for the Kubernetes placement.
type gatewayAdvisory struct {
	suite, id string
	d         func(*testing.T, *gatewayDocker)
	k         func(*testing.T, *gatewayLab)
}

// gatewayDocker is the Docker half: a served Traefik route and a pinned placement on DinD.
type gatewayDocker struct {
	edge    *routeEdgeLab
	node    node
	control runtime.ResolvedPlacement
	state   []string
}

func (d *gatewayDocker) refusePlacement(t *testing.T, suite, id string) {
	t.Helper()
	for _, tc := range testkit.DockerAdvisoryPlacements {
		if tc.Suite != suite || tc.ID != id {
			continue
		}
		in := pinned(d.node, 0x90, 10, d.edge.digest, 5, 1)
		seen := observe(t, d.node, d.control)
		tc.Change(&in, &seen)
		planned, err := d.node.planner.Plan(in, seen)
		if !errors.Is(err, tc.Want) || len(planned.Actions) != 0 {
			t.Fatalf("plan = %+v, %v; want %s and no actions", planned, err, tc.Want)
		}
		if after := readDockerAdvisoryState(d.node); !slices.Equal(d.state, after) {
			t.Fatal("rejected placement changed DinD containers, networks or volumes")
		}
		onlyReplica(t, d.node, d.control, true)
		t.Log("runtime effect D: 정상 배치 유지, 거부 뒤 작업·컨테이너·네트워크·볼륨 변화 0")
		return
	}
	t.Fatalf("no Docker placement advisory %s/%s", suite, id)
}

var gatewayAdvisories = []gatewayAdvisory{
	{"CT-EDGE-01", "GHSA-478p-cx3j-hghc", func(t *testing.T, d *gatewayDocker) {
		d.edge.refuseApply(t, func(t *testing.T, _ string, next runtime.RouteIntent) *runtime.VerifiedEnvelope {
			next.Backends = next.Backends[:1]
			envelope := d.edge.boundRoute(t, next, work.ActionApplyRoute)
			return &envelope
		})
	}, func(t *testing.T, g *gatewayLab) {
		g.refuseRoute(t, "route to an application the caller does not own", func(spec r2Config) {
			spec["applicationRef"] = must((id.Random{}).New()).String()
		}, http.StatusNotFound, "E-RES-001")
	}},
	{"CT-POL-01", "GHSA-478p-cx3j-hghc", func(t *testing.T, d *gatewayDocker) {
		d.edge.refusePrepare(t, d.edge.last, hostnameAttack("app.example.test`) || Host(`admin.example.test"))
	}, func(t *testing.T, g *gatewayLab) {
		g.refuseRoute(t, "route host with an injected rule", hostChange("route.r3b.test`) || Host(`admin.example.test"),
			http.StatusUnprocessableEntity, "E-REQ-006")
	}},
	{"CT-EDGE-01", "GHSA-q9qw-ch66-5hw3", func(t *testing.T, d *gatewayDocker) {
		d.edge.refusePrepare(t, d.edge.last, hostnameAttack("*.edge.test"))
	}, func(t *testing.T, g *gatewayLab) {
		g.refuseRoute(t, "wildcard route host", hostChange("*.r3b.test"), http.StatusUnprocessableEntity, "E-REQ-006")
	}},
	{"CT-POL-01", "GHSA-q9qw-ch66-5hw3", func(t *testing.T, d *gatewayDocker) {
		d.edge.refusePrepare(t, d.edge.last, hostnameAttack("edge.test/invalid"))
	}, func(t *testing.T, g *gatewayLab) {
		g.refuseRoute(t, "route host with a path", hostChange("route.r3b.test/invalid"), http.StatusUnprocessableEntity, "E-REQ-006")
	}},
	{"CT-EDGE-01", "GHSA-5qmc-4xhw-j6vp", func(t *testing.T, d *gatewayDocker) {
		d.edge.refusePrepare(t, d.edge.last, hostnameAttack("management.edge.test"))
	}, func(t *testing.T, g *gatewayLab) {
		g.serve("admin.example.test", http.StatusNotFound)
		t.Log("K Gateway 리스너가 승인되지 않은 호스트 admin.example.test를 서빙하지 않음(HTTP 404)")
		g.refuseRoute(t, "route host outside the hostname syntax", hostChange("Admin.Example.Test"), http.StatusUnprocessableEntity, "E-REQ-006")
	}},
	{"CT-POL-01", "GHSA-ggqh-98fj-8mg9", func(t *testing.T, d *gatewayDocker) {
		d.edge.refusePrepare(t, d.edge.last, hostnameAttack("app.example.test;reload"))
	}, func(t *testing.T, g *gatewayLab) {
		g.refuseRoute(t, "route host with a reload directive", hostChange("route.r3b.test;reload"), http.StatusUnprocessableEntity, "E-REQ-006")
	}},
	{"CT-EDGE-01", "GHSA-h8q2-p3w4-m3mr", func(t *testing.T, d *gatewayDocker) {
		d.edge.refusePrepare(t, runtime.LastKnownRoute{}, func(intent *runtime.RouteIntent) {
			intent.Resource = runtime.ResourceRef{ID: work.ID{0x41}, Generation: 1, Fence: 1}
		})
	}, func(t *testing.T, g *gatewayLab) {
		body := g.route(func(r2Config) {})
		body["name"] = "../routes/advisory"
		g.refuse(t, "route named outside the name syntax", r4RESTEnv+"/routes/plan", body, http.StatusUnprocessableEntity, "E-REQ-006")
	}},
	{"CT-EDGE-01", "GHSA-xmmr-fhf3-cwwj", func(t *testing.T, d *gatewayDocker) {
		d.edge.refusePrepare(t, d.edge.last, func(intent *runtime.RouteIntent) { intent.Backends[0].Host = "web.default.svc" })
	}, func(t *testing.T, g *gatewayLab) {
		g.refuseRoute(t, "route to a cluster DNS backend", func(spec r2Config) { spec["service"] = "web.default.svc" },
			http.StatusUnprocessableEntity, "E-REQ-006")
	}},
	{"CT-POL-01", "GHSA-xmmr-fhf3-cwwj", func(t *testing.T, d *gatewayDocker) {
		d.edge.refusePrepare(t, d.edge.last, func(intent *runtime.RouteIntent) { intent.Backends[0].Host = "127.0.0.1" })
	}, func(t *testing.T, g *gatewayLab) {
		g.refuseRoute(t, "route to a loopback backend", func(spec r2Config) { spec["service"] = "127.0.0.1" },
			http.StatusUnprocessableEntity, "E-REQ-006")
	}},
	{"CT-EDGE-01", "GHSA-q7rg-2j7p-83gp", func(t *testing.T, d *gatewayDocker) {
		d.edge.refusePrepare(t, runtime.LastKnownRoute{}, func(*runtime.RouteIntent) {})
	}, func(t *testing.T, g *gatewayLab) {
		g.refuseRoute(t, "route without an approved group", func(spec r2Config) {
			spec["routing"] = r2Config{"mode": "single", "groupRefs": []string{}}
		}, http.StatusUnprocessableEntity, "E-REQ-006")
	}},
	{"CT-POL-01", "GHSA-q7rg-2j7p-83gp", func(t *testing.T, d *gatewayDocker) {
		d.edge.refusePrepare(t, d.edge.last, func(intent *runtime.RouteIntent) { intent.Resource.ID = work.ID{} })
	}, func(t *testing.T, g *gatewayLab) {
		g.refuseRoute(t, "route host with an encoded path", hostChange("route.r3b.test%2f..%2fdynamic"), http.StatusUnprocessableEntity, "E-REQ-006")
	}},
	{"CT-EDGE-01", "GHSA-j6qq-xg73-ghqg", func(t *testing.T, d *gatewayDocker) {
		d.edge.refuseApply(t, func(t *testing.T, _ string, next runtime.RouteIntent) *runtime.VerifiedEnvelope {
			envelope := d.edge.boundRoute(t, next, work.ActionRunBuild)
			return &envelope
		})
	}, func(t *testing.T, g *gatewayLab) {
		g.refuse(t, "route body sent as a release", g.path+"/releases/plan", g.route(func(r2Config) {}),
			http.StatusUnprocessableEntity, "E-REQ-006")
	}},
	{"CT-POL-01", "GHSA-jxxj-gmpx-h5rj", func(t *testing.T, d *gatewayDocker) {
		d.refusePlacement(t, "CT-POL-01", "GHSA-jxxj-gmpx-h5rj")
	}, func(t *testing.T, g *gatewayLab) {
		g.refuseRelease(t, "release a mutable tag", func(body r2Config) {
			body["oci"] = r2Config{"digest": "registry.example.test/team/web:latest"}
		}, http.StatusUnprocessableEntity, "E-REQ-006")
	}},
	{"CT-POL-01", "GHSA-j395-3pqh-9r5g", func(t *testing.T, d *gatewayDocker) {
		d.refusePlacement(t, "CT-POL-01", "GHSA-j395-3pqh-9r5g")
	}, func(t *testing.T, g *gatewayLab) {
		var app server.Application
		g.api.call(http.MethodGet, g.path, nil, "", http.StatusOK, &app)
		g.refuse(t, "release to a placement of another application", g.path+"/releases/plan", r2Config{
			"baseGeneration": app.Metadata.Generation, "oci": r2Config{"digest": "sha256:" + g.image.String()},
			"placementRefs": []string{must((id.Random{}).New()).String()},
		}, http.StatusUnprocessableEntity, "E-RUN-002")
	}},
	{"E2E-06", "GHSA-jxxj-gmpx-h5rj", func(t *testing.T, d *gatewayDocker) {
		d.refusePlacement(t, "CT-POL-01", "GHSA-jxxj-gmpx-h5rj")
	}, func(t *testing.T, g *gatewayLab) {
		g.refuseSupply(t)
	}},
}

// refuseSupply releases a digest that no approval certified to the Kubernetes placement and offers the supply intake
// an approval signed by a key the installation does not trust. The intake must refuse it, and the operation must stay
// without signed work for the cluster.
func (g *gatewayLab) refuseSupply(t *testing.T) {
	t.Helper()
	var app server.Application
	g.api.call(http.MethodGet, g.path, nil, "", http.StatusOK, &app)
	var uncertified work.Digest
	must(rand.Read(uncertified[:]))
	op := g.api.apply(g.api.plan(g.path+"/releases/plan", r2Config{
		"baseGeneration": app.Metadata.Generation, "oci": r2Config{"digest": "sha256:" + uncertified.String()},
		"placementRefs": []string{d035KPlacement},
	}))
	g.supplied = work.ID(op.Metadata.Uid).String()
	ref := ports.SupplyWorkRef{Organization: r2ID(r2Org), Operation: model.OperationID(op.Metadata.Uid), TrustGeneration: 1}
	job := must(g.intake.Load(g.lab.ctx, ref))
	if job == nil || job.Ready || job.Source.Image != uncertified {
		t.Fatalf("the uncertified release is not waiting for supply: %+v", job)
	}
	_, forger, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	proof := ports.OCIApproval{Platforms: []string{"linux/amd64"}}
	proof.Signature = ed25519.Sign(forger, must(attestation.OCIApprovalMessage(*job, proof.Platforms)))
	if revision, err := g.intake.Finalize(g.lab.ctx, ports.SupplyResult{Ref: ref, OCI: &proof}); err == nil {
		t.Fatalf("supply intake registered revision %s for an approval of an untrusted key", revision)
	}
	if job = must(g.intake.Load(g.lab.ctx, ref)); job == nil || job.Ready {
		t.Fatalf("the refused supply became ready: %+v", job)
	}
	t.Logf("제품 거부: 승인되지 않은 digest %s의 공급 결과를 신뢰하지 않는 키 서명으로 제출 -> 공급 접수 거부", uncertified)
}

// gatewayShared names the cells that TestGatewayRuntimeAdvisories binds; the Docker-only tests leave them out.
func gatewayShared(suite, id string) bool {
	return slices.ContainsFunc(gatewayAdvisories, func(tc gatewayAdvisory) bool { return tc.suite == suite && tc.id == id })
}

// TestGatewayRuntimeAdvisories binds the v0.1 runtime cells whose defense both the Docker runtime and the K Gateway
// runtime enforce (D-066 (가)). Each cell refuses the advisory on DinD with its Docker effect, then on the disposable
// k3s Gateway profile: the product issues a restart to the Kubernetes placement as the control, refuses the advisory's
// request, and leaves the cluster objects, the operator route, what the Gateway serves and every issued work as they
// were. It needs CODENAME_TEST_K3S_PRODUCT=1 test/integration/kubernetes/run.sh isolated gateway.
func TestGatewayRuntimeAdvisories(t *testing.T) {
	g := openGatewayLab(t)
	edge := openRouteEdgeLab(t, "gateway-advisory")
	d := &gatewayDocker{edge: edge, node: edge.nodes[2]}
	d.control = pinned(d.node, 0x90, 10, edge.digest, 5, 1)
	apply(t, d.node, d.control)
	onlyReplica(t, d.node, d.control, true)
	d.state = readDockerAdvisoryState(d.node)
	for _, tc := range gatewayAdvisories {
		t.Run(tc.suite+"/"+tc.id+"/v0.1 런타임", func(t *testing.T) {
			g.within(t)
			g.supplied = ""
			g.issue(t)
			before := g.snapshot()
			tc.d(t, d)
			tc.k(t, g)
			if after := g.snapshot(); !slices.Equal(before, after) {
				t.Fatalf("the refused request changed the Kubernetes placement or issued work:\nbefore %q\nafter  %q", before, after)
			}
			if body := g.serve(gatewayRouteHost, http.StatusOK); string(body) != string(g.served) {
				t.Fatal("the refused request changed what the Gateway serves")
			}
			t.Log("runtime effect K Gateway: 제품 재시작 발급으로 Pod 교체 확인, 거부 뒤 클러스터 객체·운영자 HTTPRoute·Gateway 서빙·발급 작업 변화 0")
		})
	}
}
