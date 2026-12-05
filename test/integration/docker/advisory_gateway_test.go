//go:build integration

package docker_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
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
	"github.com/codename-dev/codename/internal/platform/errcode"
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
	// gatewayLabWindow keeps the DinD nodes and the database of the lab alive across the cells of one top-level test,
	// which the RC ledger runs as its own profile within 10 minutes (06:789).
	gatewayLabWindow = 10 * time.Minute
	// The victim organization's initial data (06:789 SQL seeds): an application with a web service placed in a group
	// that carries the same ID as the lab's Kubernetes group, and a second group of its own.
	gatewayVictimOrg       = "00000000-0000-4000-8000-0000000003a0"
	gatewayVictimApp       = "00000000-0000-4000-8000-0000000003a4"
	gatewayVictimGroup     = "00000000-0000-4000-8000-0000000003a8"
	gatewayVictimPlacement = "00000000-0000-4000-8000-0000000003a7"
)

const gatewayVictimSeed = `
INSERT INTO organizations (id,installation_id,name) VALUES ('00000000-0000-4000-8000-0000000003a0','INSTALLATION','advisory-victim');
INSERT INTO projects (org_id,id,name) VALUES ('00000000-0000-4000-8000-0000000003a0','00000000-0000-4000-8000-0000000003a1','victim');
INSERT INTO environments (org_id,project_id,id,name)
VALUES ('00000000-0000-4000-8000-0000000003a0','00000000-0000-4000-8000-0000000003a1','00000000-0000-4000-8000-0000000003a2','production');
INSERT INTO registry_accounts (org_id,id,name,origin,repository)
VALUES ('00000000-0000-4000-8000-0000000003a0','00000000-0000-4000-8000-0000000003a3','victim-registry','https://docker.io','traefik/whoami');
INSERT INTO applications (org_id,project_id,environment_id,id,name,spec_digest,spec,registry_id)
SELECT '00000000-0000-4000-8000-0000000003a0','00000000-0000-4000-8000-0000000003a1','00000000-0000-4000-8000-0000000003a2',
    '00000000-0000-4000-8000-0000000003a4','victim-web',sha256(convert_to(seeded.spec::text,'UTF8')),seeded.spec,'00000000-0000-4000-8000-0000000003a3'
FROM (SELECT '{"source":{"image":"docker.io/traefik/whoami@sha256:200689790a0a0ea48ca45992e0450bc26ccab5307375b41c84dfc4f2475937ab"},"services":{"web":{"type":"web","availability":"replicated","ports":[{"name":"http","port":8080,"protocol":"http"}]}},"placements":[{"name":"kube","service":"web","groupRef":"00000000-0000-4000-8000-0000000001c3","replicas":1}]}'::jsonb AS spec) AS seeded;
INSERT INTO services (org_id,project_id,environment_id,application_id,id,name,availability,spec)
VALUES ('00000000-0000-4000-8000-0000000003a0','00000000-0000-4000-8000-0000000003a1','00000000-0000-4000-8000-0000000003a2',
    '00000000-0000-4000-8000-0000000003a4','00000000-0000-4000-8000-0000000003a5','web','replicated',
    '{"type":"web","availability":"replicated","ports":[{"name":"http","port":8080,"protocol":"http"}]}');
INSERT INTO placement_groups (org_id,id,name,runtime) VALUES
    ('00000000-0000-4000-8000-0000000003a0','00000000-0000-4000-8000-0000000001c3','victim-kube','kubernetes'),
    ('00000000-0000-4000-8000-0000000003a0','00000000-0000-4000-8000-0000000003a8','victim-edge','kubernetes');
INSERT INTO placement_group_grants (org_id,project_id,environment_id,group_id) VALUES
    ('00000000-0000-4000-8000-0000000003a0','00000000-0000-4000-8000-0000000003a1','00000000-0000-4000-8000-0000000003a2','00000000-0000-4000-8000-0000000001c3'),
    ('00000000-0000-4000-8000-0000000003a0','00000000-0000-4000-8000-0000000003a1','00000000-0000-4000-8000-0000000003a2','00000000-0000-4000-8000-0000000003a8');
INSERT INTO placements (org_id,project_id,environment_id,application_id,id,service_id,group_id,name,desired_replicas) VALUES
    ('00000000-0000-4000-8000-0000000003a0','00000000-0000-4000-8000-0000000003a1','00000000-0000-4000-8000-0000000003a2',
     '00000000-0000-4000-8000-0000000003a4','00000000-0000-4000-8000-0000000003a7','00000000-0000-4000-8000-0000000003a5',
     '00000000-0000-4000-8000-0000000001c3','kube',1),
    ('00000000-0000-4000-8000-0000000003a0','00000000-0000-4000-8000-0000000003a1','00000000-0000-4000-8000-0000000003a2',
     '00000000-0000-4000-8000-0000000003a4','00000000-0000-4000-8000-0000000003a9','00000000-0000-4000-8000-0000000003a5',
     '00000000-0000-4000-8000-0000000003a8','edge',1);
`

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
	key      ed25519.PrivateKey
	image    work.Digest
	revision work.ID
	path     string
	app      string
	served   []byte
	// supplied is the operation a cell's own release left waiting for supply; it is not issued work.
	supplied string
	// other is the Kubernetes placement of a second application, declared before the cells take their snapshots.
	other string
	// dns answers the manual DNS ownership proof of the product routes the cells plan.
	dns *gatewayLabDNS
	// refused is the operation of a route the connector refused: a runtime check issues the attack, so the cell
	// compares the work of every other operation.
	refused string
}

func openGatewayLab(t *testing.T) *gatewayLab {
	t.Helper()
	testkit.WithLiveTimeout(t, gatewayLabWindow)
	// The serving process stops on SIGTERM so that a restart replaces the Pod within the agent's 30-second apply bound
	// instead of waiting out the termination grace period of a PID 1 that ignores the signal.
	f, lab, engine, image := d035MixedFixtureServing(t, []string{"/bin/sh", "-c",
		`trap 'kill "$server"; exit 0' TERM; /bin/httpd -f -p 8080 -h /data & server=$!; wait "$server"`},
		// The roles carry the edge signer, edge work relay and route completion sockets through which the product
		// issues and finalizes the K Gateway routes of the cells (as in TestS3ProductKubernetesTransitionAdoption).
		func(f *r2Fixture) { f.directRoutes, f.routeCompletion = true, true })
	f.startAgent(strings.TrimPrefix(engine.DaemonHost(), "unix://"))
	dns := newGatewayLabDNS()
	f.routeTXT = dns.verify
	f.kubernetesRoute = f.signerKubernetesRoute()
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
	f.sql(strings.ReplaceAll(gatewayVictimSeed, "INSTALLATION", r2Installation))
	g := &gatewayLab{t: t, f: f, lab: lab, engine: engine, routes: must(gatewayclient.NewForConfig(cfg)), api: api,
		intake: intake, key: key, image: image, revision: revision, path: path, app: work.ID(app.Metadata.Uid).String(), dns: dns}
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
func (g *gatewayLab) issue(t *testing.T) (string, int) {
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
	return operation, signed
}

// snapshot is what a refused request must leave as it was. The cluster part holds the connector's and the operator's
// objects in both namespaces and the workload containers of the Docker placement; the work part counts every
// operation, signing intent, signed envelope and receipt of the installation except the supply cell's waiting release
// and the operation of a route the connector refused.
func (g *gatewayLab) snapshot() (cluster []string, issued string) {
	g.t.Helper()
	ctx, ns := g.lab.ctx, g.lab.namespace
	for _, item := range must(g.lab.admin.AppsV1().Deployments(ns).List(ctx, meta.ListOptions{})).Items {
		cluster = append(cluster, fmt.Sprintf("deployment %s %s %d %v", item.Name, item.UID, item.Generation, item.Spec.Template.Labels))
	}
	for _, item := range must(g.lab.admin.CoreV1().Services(ns).List(ctx, meta.ListOptions{})).Items {
		ports := must(json.Marshal(item.Spec.Ports))
		cluster = append(cluster, fmt.Sprintf("service %s %s %v %s", item.Name, item.UID, item.Spec.Selector, ports))
	}
	for _, item := range must(g.lab.admin.CoreV1().Pods(ns).List(ctx, meta.ListOptions{})).Items {
		if item.DeletionTimestamp == nil {
			cluster = append(cluster, fmt.Sprintf("pod %s %s %s", item.Name, item.UID, item.Spec.Containers[0].Image))
		}
	}
	for _, namespace := range []string{ns, g.lab.gateway} {
		for _, item := range must(g.routes.GatewayV1().HTTPRoutes(namespace).List(ctx, meta.ListOptions{})).Items {
			spec := must(json.Marshal(item.Spec))
			cluster = append(cluster, fmt.Sprintf("httproute %s/%s %s %d %s", namespace, item.Name, item.UID, item.Generation, spec))
		}
		for _, item := range must(g.routes.GatewayV1().Gateways(namespace).List(ctx, meta.ListOptions{})).Items {
			spec := must(json.Marshal(item.Spec))
			cluster = append(cluster, fmt.Sprintf("gateway %s/%s %s %d %s", namespace, item.Name, item.UID, item.Generation, spec))
		}
	}
	for _, item := range r4WorkloadContainers(g.t, g.engine) {
		cluster = append(cluster, fmt.Sprintf("container %s %s %s", item.ID, item.State, item.Image))
	}
	g.f.query(`SELECT (SELECT count(*) FROM operations WHERE id::text NOT IN ($1,$2)) || '/' ||
(SELECT count(*) FROM step_signing_intents WHERE operation_id::text <> $2) || '/' ||
(SELECT count(*) FROM signed_envelopes WHERE operation_id::text <> $2) || '/' ||
(SELECT count(*) FROM work_receipts WHERE operation_id::text <> $2)`, &issued, g.supplied, g.refused)
	slices.Sort(cluster)
	return cluster, issued
}

// refuse sends a request the product must refuse and returns the problem code.
func (g *gatewayLab) refuse(t *testing.T, label, path string, body r2Config, status int, code string) string {
	t.Helper()
	var problem server.Problem
	g.api.call(http.MethodPost, path, body, "", status, &problem)
	if problem.Code != code {
		t.Fatalf("%s: problem %s, want %s", label, problem.Code, code)
	}
	t.Logf("제품 거부: %s -> HTTP %d %s", label, status, code)
	return code
}

func (g *gatewayLab) route(name string, change func(spec r2Config)) r2Config {
	spec := r2Config{"host": gatewayRouteHost, "applicationRef": g.app, "service": "web", "port": "http",
		"exposure": r2Config{"mode": "edge"}, "dns": r2Config{"mode": "manual"},
		"routing": r2Config{"mode": "single", "groupRefs": []string{gatewayKubeGroup}}}
	change(spec)
	return r2Config{"name": name, "baseGeneration": 0, "spec": spec}
}

// routePair is the minimal pair of a route cell: the product plans the route of the own application for the
// Kubernetes group, then refuses the same route with the one attack attribute changed.
func (g *gatewayLab) routePair(t *testing.T, label string, change func(body r2Config), status int, code string) string {
	t.Helper()
	name := "advisory-" + strings.ToLower(must((id.Random{}).New()).String()[:8])
	// A route on the Kubernetes group is planned only on a fresh signed cluster verification.
	g.lab.waitFreshClusterVerification()
	var plan server.ChangePlan
	g.api.call(http.MethodPost, r4RESTEnv+"/routes/plan", g.route(name, func(r2Config) {}), "", http.StatusCreated, &plan)
	t.Logf("대조군: 같은 경로의 자기 라우트 계획 %s 생성", plan.Metadata.Uid)
	attack := g.route(name, func(r2Config) {})
	change(attack)
	return g.refuse(t, label, r4RESTEnv+"/routes/plan", attack, status, code)
}

func specChange(change func(spec r2Config)) func(r2Config) {
	return func(body r2Config) { change(body["spec"].(r2Config)) }
}

func hostChange(host string) func(r2Config) {
	return specChange(func(spec r2Config) { spec["host"] = host })
}

// releasePair is the minimal pair of a release cell: the product plans the release of a digest for the own Kubernetes
// placement, then refuses the same release with the one attack attribute changed.
func (g *gatewayLab) releasePair(t *testing.T, label string, change func(body r2Config), status int, code string) string {
	t.Helper()
	var app server.Application
	g.api.call(http.MethodGet, g.path, nil, "", http.StatusOK, &app)
	var digest work.Digest
	must(rand.Read(digest[:]))
	body := func() r2Config {
		return r2Config{"baseGeneration": app.Metadata.Generation, "oci": r2Config{"digest": "sha256:" + digest.String()},
			"placementRefs": []string{d035KPlacement}}
	}
	var plan server.ChangePlan
	g.api.call(http.MethodPost, g.path+"/releases/plan", body(), "", http.StatusCreated, &plan)
	t.Logf("대조군: 같은 경로의 자기 배치 릴리스 계획 %s 생성", plan.Metadata.Uid)
	attack := body()
	change(attack)
	return g.refuse(t, label, g.path+"/releases/plan", attack, status, code)
}

// otherPlacement declares a second application of the own organization through the product and returns the ID of its
// Kubernetes placement: a real placement that belongs to another application.
func (g *gatewayLab) otherPlacement() string {
	g.t.Helper()
	if g.other != "" {
		return g.other
	}
	spec := r2Config{
		"source": r2Config{"image": fixtureRepo + ":fixture"},
		"services": r2Config{"web": r2Config{"type": "web", "availability": "replicated",
			"ports": []r2Config{{"name": "http", "port": 8080, "protocol": "http"}}}},
		"placements": []r2Config{{"name": "kube", "service": "web", "groupRef": gatewayKubeGroup, "replicas": 1}},
	}
	body := r2Config{"documents": []r2Config{{"apiVersion": "codename.example/v1alpha1", "kind": "Application",
		"metadata": r2Config{"name": "advisory-other"}, "spec": spec}}}
	var diff struct{ BaseGenerations map[string]int }
	g.api.call(http.MethodPost, r4RESTEnv+"/spec/diff", body, "", http.StatusOK, &diff)
	body["baseGenerations"] = diff.BaseGenerations
	g.api.apply(g.api.plan(r4RESTEnv+"/spec/plan", body))
	var placement string
	g.f.waitWithin(30*time.Second, "the other application's placement", func() bool {
		g.f.query(`SELECT coalesce((SELECT p.id::text FROM placements p JOIN applications a ON (a.org_id,a.id)=(p.org_id,p.application_id)
WHERE a.name='advisory-other' AND p.archived_at IS NULL),'')`, &placement)
		return placement != ""
	})
	g.other = placement
	return placement
}

// gatewayAdvisory is one D·K Gateway cell. The defense map lists the product checks on the path in order, the first
// check specific to the advisory (the one that tells the attack from the control) and the class of 06:789 and
// rulings/advisory-runtime-cell-boundary.md. d refuses the advisory on the Docker runtime and records its effect. k
// sends the minimal pair to the product for the Kubernetes placement and returns the refusal code; an empty code means
// the K half is no K effect of the advisory: a common core cell observed on D through the product executor, or a cell
// whose work kind has no K issuance in v0.1 (partial in the ledger). after runs once the unchanged state is confirmed.
type gatewayAdvisory struct {
	suite, id, defense string
	d                  func(*testing.T, *gatewayDocker)
	k                  func(*testing.T, *gatewayLab) string
	after              func(*testing.T, *gatewayLab)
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
		after := readDockerAdvisoryState(d.node)
		if !slices.Equal(d.state, after) {
			t.Fatal("rejected placement changed DinD containers, networks or volumes")
		}
		onlyReplica(t, d.node, d.control, true)
		t.Log(effectLine(d.state, after, "정상 배치 유지, 거부 뒤 작업·컨테이너·네트워크·볼륨 변화 0"))
		return
	}
	t.Fatalf("no Docker placement advisory %s/%s", suite, id)
}

// The host shape of a route is the attack attribute of these cells. On every v0.1 path (D edge route and K
// placement group alike) the first check specific to it is the CP host check: the Hostname pattern of the OpenAPI
// document embedded in the generated server (server.GetSpec, validated by internal/cp/rest/register.go; generated from
// api/openapi/openapi.yaml) and then domainrouting.ValidPublicHost (internal/cp/rest/specs.go:204). The host is a
// request input, not runtime state, so the class is (나) CP.
const hostDefense = "CP 내장 OpenAPI 명세 Hostname 패턴(server.GetSpec, rest/register.go 검증) → ValidPublicHost(specs.go:204) → 라우트 계획; 첫 권고 고유 검사 = CP 호스트 형태 검사; (나) CP: 호스트는 요청 입력이고 런타임 상태에 기대지 않음"

var gatewayHostAdvisories = []gatewayAdvisory{
	{"CT-POL-01", "GHSA-478p-cx3j-hghc", hostDefense, func(t *testing.T, d *gatewayDocker) {
		d.edge.refusePrepare(t, d.edge.last, hostnameAttack("app.example.test`) || Host(`admin.example.test"))
	}, func(t *testing.T, g *gatewayLab) string {
		return g.routePair(t, "route host with an injected rule", hostChange("route.r3b.test`) || Host(`admin.example.test"),
			http.StatusUnprocessableEntity, "E-REQ-006")
	}, nil},
	{"CT-EDGE-01", "GHSA-q9qw-ch66-5hw3", hostDefense, func(t *testing.T, d *gatewayDocker) {
		d.edge.refusePrepare(t, d.edge.last, hostnameAttack("*.edge.test"))
	}, func(t *testing.T, g *gatewayLab) string {
		return g.routePair(t, "wildcard route host", hostChange("*.r3b.test"), http.StatusUnprocessableEntity, "E-REQ-006")
	}, nil},
	{"CT-POL-01", "GHSA-q9qw-ch66-5hw3", hostDefense, func(t *testing.T, d *gatewayDocker) {
		d.edge.refusePrepare(t, d.edge.last, hostnameAttack("edge.test/invalid"))
	}, func(t *testing.T, g *gatewayLab) string {
		return g.routePair(t, "route host with a path", hostChange("route.r3b.test/invalid"), http.StatusUnprocessableEntity, "E-REQ-006")
	}, nil},
	{"CT-POL-01", "GHSA-ggqh-98fj-8mg9", hostDefense, func(t *testing.T, d *gatewayDocker) {
		d.edge.refusePrepare(t, d.edge.last, hostnameAttack("app.example.test;reload"))
	}, func(t *testing.T, g *gatewayLab) string {
		return g.routePair(t, "route host with a reload directive", hostChange("route.r3b.test;reload"), http.StatusUnprocessableEntity, "E-REQ-006")
	}, nil},
	{"CT-POL-01", "GHSA-q7rg-2j7p-83gp", hostDefense, func(t *testing.T, d *gatewayDocker) {
		d.edge.refusePrepare(t, d.edge.last, func(intent *runtime.RouteIntent) { intent.Resource.ID = work.ID{} })
	}, func(t *testing.T, g *gatewayLab) string {
		return g.routePair(t, "route host with an encoded path", hostChange("route.r3b.test%2f..%2fdynamic"),
			http.StatusUnprocessableEntity, "E-REQ-006")
	}, nil},
	{"CT-EDGE-01", "GHSA-5qmc-4xhw-j6vp",
		"D 제품 경로: CP 라우트 계획(Hostname 패턴·ValidPublicHost(specs.go:204)는 호스트 형태만 보고 management.edge.test 같은 공개 형태 이름을 통과시킴; 전역 host_reservations는 v0.1 제품이 관리 호스트를 넣지 않음(route 종류 INSERT뿐, route_ownership.go:84)) → 승인 → 에지 작업 원천(edge_work.go) → 서명 ApplyRoute → 에지 세션 → Executor.Run(작업 키 입력·BindEdgeRoute는 호스트 이름의 관리 여부를 보지 않음) → EdgeRoutes.publishEdgePath(edge_routes.go:121-129: Validate, 그다음 Prepare → render → Validate) → Traefik 렌더러 Validate의 예약 호스트(traefik.Options.ReservedHosts, config.go:46) = 첫 권고 고유 검사(노드, 시험은 같은 검사를 Prepare로 구동); " +
			"K 제품 경로: CP 라우트 계획(같은 호스트 형태 검사; K 그룹 계획은 커넥터 합의·클러스터 검증·첫 결속·리스너 이름만 보고 호스트가 리스너에 있는지는 보지 않음, kubernetes_route_plan.go) → 수동 DNS 소유 증명 → 적용 → K 라우트 작업 원천·서명(kubernetes_route_work.go) → cluster-connector 서명 ApplyRoute(host·websecure 리스너) → 런타임 세션 → KubernetesRevisionBinder.route(executor/kubernetes.go:63-79: 네임스페이스·Gateway·리스너 이름 대조, 호스트는 형태만) → Executor.applyVerified(adapters/kubernetes/executor.go:220)의 CapabilitySet.AllowsKubernetesHostname(ports/runtime/kubernetes.go:311: 운영자 Gateway 리스너 호스트) = 첫 권고 고유 검사(노드, HTTPRoute 쓰기 전); 공격 = 리스너 밖 호스트 management.r3b.test, 대조군 = 같은 경로의 리스너 호스트 route.r3b.test; (가) 런타임 상태 공격: 공격은 런타임이 서빙하는 호스트(D 관리 호스트, K Gateway 리스너)에 기댐",
		func(t *testing.T, d *gatewayDocker) {
			d.edge.refusePrepare(t, d.edge.last, hostnameAttack("management.edge.test"))
		}, func(t *testing.T, g *gatewayLab) string {
			return g.refuseListenerHost(t, "management.r3b.test")
		}, func(t *testing.T, g *gatewayLab) {
			g.acceptListenerHost(t)
		}},
}

var gatewayRouteAdvisories = []gatewayAdvisory{
	{"CT-EDGE-01", "GHSA-478p-cx3j-hghc",
		"CP 라우트 계획 RoutePlanServicePort(route_plans.sql: (org,project,environment,application) 범위의 서비스·포트·배치 그룹) + RLS tenant_scope(0001_init.sql: 조직 경계) = 첫 권고 고유 검사(라우팅 소유); (나) CP: 대상 앱은 피해 조직의 실제 앱이고 런타임 상태에 기대지 않음",
		func(t *testing.T, d *gatewayDocker) {
			d.edge.refuseApply(t, func(t *testing.T, _ string, next runtime.RouteIntent) *runtime.VerifiedEnvelope {
				next.Backends = next.Backends[:1]
				envelope := d.edge.boundRoute(t, next, work.ActionApplyRoute)
				return &envelope
			})
		}, func(t *testing.T, g *gatewayLab) string {
			return g.routePair(t, "route to the victim organization's application", specChange(func(spec r2Config) {
				spec["applicationRef"] = gatewayVictimApp
			}), http.StatusNotFound, "E-RES-001")
		}, nil},
	{"CT-EDGE-01", "GHSA-h8q2-p3w4-m3mr",
		"CP 내장 OpenAPI 명세 라우트 이름 패턴(server.GetSpec RoutePlan.name → Name ^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$, rest/register.go 검증) = 첫 권고 고유 검사이자 유일한 판별 검사(경로 탈출 이름; 패턴을 끄면 같은 계획이 201로 수락됨); (나) CP: 이름은 요청 입력",
		func(t *testing.T, d *gatewayDocker) {
			d.edge.refusePrepare(t, runtime.LastKnownRoute{}, func(intent *runtime.RouteIntent) {
				intent.Resource = runtime.ResourceRef{ID: work.ID{0x41}, Generation: 1, Fence: 1}
			})
		}, func(t *testing.T, g *gatewayLab) string {
			return g.routePair(t, "route named outside the name syntax", func(body r2Config) { body["name"] = "../routes/advisory" },
				http.StatusUnprocessableEntity, "E-REQ-006")
		}, nil},
	{"CT-EDGE-01", "GHSA-xmmr-fhf3-cwwj",
		"CP 내장 OpenAPI 명세 라우트 서비스 이름 패턴(server.GetSpec RouteSpec.service → Name: 점·콜론 없는 DNS 레이블) = 첫 권고 고유 검사(백엔드는 선언된 서비스 이름; 패턴을 끄면 422 대신 뒤 단계에서 404); 뒤 단계 RoutePlanServicePort의 서비스 이름 조건(route_plans.sql:12, 선언된 서비스만)은 심층 방어이고 판별 검사가 아님; (나) CP",
		func(t *testing.T, d *gatewayDocker) {
			d.edge.refusePrepare(t, d.edge.last, func(intent *runtime.RouteIntent) { intent.Backends[0].Host = "web.default.svc" })
		}, func(t *testing.T, g *gatewayLab) string {
			return g.routePair(t, "route to a cluster DNS backend", specChange(func(spec r2Config) { spec["service"] = "web.default.svc" }),
				http.StatusUnprocessableEntity, "E-REQ-006")
		}, nil},
	{"CT-POL-01", "GHSA-xmmr-fhf3-cwwj",
		"CP 내장 OpenAPI 명세 라우트 서비스 이름 패턴(server.GetSpec RouteSpec.service → Name: 점·콜론 없는 DNS 레이블) = 첫 권고 고유 검사(백엔드는 선언된 서비스 이름; 패턴을 끄면 422 대신 뒤 단계에서 404); 뒤 단계 RoutePlanServicePort의 서비스 이름 조건(route_plans.sql:12, 선언된 서비스만)은 심층 방어이고 판별 검사가 아님; (나) CP",
		func(t *testing.T, d *gatewayDocker) {
			d.edge.refusePrepare(t, d.edge.last, func(intent *runtime.RouteIntent) { intent.Backends[0].Host = "127.0.0.1" })
		}, func(t *testing.T, g *gatewayLab) string {
			return g.routePair(t, "route to a loopback backend", specChange(func(spec r2Config) { spec["service"] = "127.0.0.1" }),
				http.StatusUnprocessableEntity, "E-REQ-006")
		}, nil},
	{"CT-EDGE-01", "GHSA-q7rg-2j7p-83gp",
		"CP RoutePlanServicePort의 그룹 조건(route_plans.sql:14-17 NOT EXISTS: 요청 그룹마다 이 서비스의 배치가 있어야 함) = 첫 권고 고유 검사이자 유일한 판별 검사(승인된 그룹; 조건을 끄면 같은 계획이 201로 수락됨); 조직 범위(RLS tenant_scope)는 이 공격을 판별하지 않음; (나) CP: 그룹은 피해 조직의 실제 그룹",
		func(t *testing.T, d *gatewayDocker) {
			d.edge.refusePrepare(t, runtime.LastKnownRoute{}, func(*runtime.RouteIntent) {})
		}, func(t *testing.T, g *gatewayLab) string {
			return g.routePair(t, "route through the victim organization's group", specChange(func(spec r2Config) {
				spec["routing"] = r2Config{"mode": "single", "groupRefs": []string{gatewayVictimGroup}}
			}), http.StatusNotFound, "E-RES-001")
		}, nil},
	{"CT-EDGE-01", "GHSA-j6qq-xg73-ghqg",
		"작업 종류는 CP 코드가 정함(CP 입력으로 바꿀 수 없음); 제품 경로: 에지 세션(입력 action 표·서명 확인, session.go:263-266) → Executor.Run(executor.go:37-56) → CheckEnvelopeDigests → WorkKeyInput(workcodec/signing.go:90-97: 선언 action ≠ 입력 action 거부) = 첫 권고 고유 검사, 바인더·저널·런타임보다 앞; D 에지 세션(edge_session.go:260-263)과 K 런타임 세션(runtime_session.go:121)이 같은 실행기; 뒤 단계 D 렌더러 종류 검사(traefik/renderer.go:208)·K 어댑터 타입 분기는 도달하지 않음; (나) 공용 에이전트 코어: 제품 실행기로 D 관측(저널 수락 0·런타임 호출 0·노드 상태 불변)",
		func(t *testing.T, d *gatewayDocker) {
			d.edge.executorKindPair(t)
		}, func(*testing.T, *gatewayLab) string {
			return ""
		}, nil},
}

var gatewayReleaseAdvisories = []gatewayAdvisory{
	{"CT-POL-01", "GHSA-jxxj-gmpx-h5rj",
		"CP 내장 OpenAPI 명세 Digest 패턴(server.GetSpec Digest ^sha256:[0-9a-f]{64}$) → deploy.Request.valid(plans/deploy/store.go:253-254) → 저장소 어댑터 digest 해석(postgres/deploy.go:138, deployment_source.go:88-91) → 앱 고정 digest 일치(postgres/deploy.go:60·63) → 해석된 이미지 digest 필수(plans/deploy/store.go:139-141) = 첫 권고 고유 검사(가변 태그 대신 digest 고정); (나) CP: 참조는 요청 입력",
		func(t *testing.T, d *gatewayDocker) {
			d.refusePlacement(t, "CT-POL-01", "GHSA-jxxj-gmpx-h5rj")
		}, func(t *testing.T, g *gatewayLab) string {
			return g.releasePair(t, "release a mutable tag", func(body r2Config) {
				body["oci"] = r2Config{"digest": "registry.example.test/team/web:latest"}
			}, http.StatusUnprocessableEntity, "E-REQ-006")
		}, nil},
	{"CT-POL-01", "GHSA-j395-3pqh-9r5g",
		"CP ReadDeployPlacements(deploy.sql: p.application_id 범위) → applyScaleReview 개수 대조 → ReadKubernetesPlanPlacements(deploy.sql: application_id 범위)·개수 대조(kubernetes_placement_plan.go:108) = 첫 권고 고유 검사(배치는 그 앱의 것); (나) CP: 대상은 같은 조직 다른 앱의 실제 배치",
		func(t *testing.T, d *gatewayDocker) {
			d.refusePlacement(t, "CT-POL-01", "GHSA-j395-3pqh-9r5g")
		}, func(t *testing.T, g *gatewayLab) string {
			other := g.otherPlacement()
			return g.releasePair(t, "release to the placement of another application", func(body r2Config) {
				body["placementRefs"] = []string{other}
			}, http.StatusUnprocessableEntity, "E-RUN-002")
		}, nil},
	{"E2E-06", "GHSA-jxxj-gmpx-h5rj",
		"CP 공급 접수 VerifyOCI(attestation: 설치가 신뢰하는 승인 키 서명) = 첫 권고 고유 검사(공급 승인 신뢰); (나) CP: 승인 서명은 요청 입력",
		func(t *testing.T, d *gatewayDocker) {
			d.refusePlacement(t, "CT-POL-01", "GHSA-jxxj-gmpx-h5rj")
		}, func(t *testing.T, g *gatewayLab) string {
			return g.refuseSupply(t)
		}, func(t *testing.T, g *gatewayLab) {
			g.acceptSupply(t)
		}},
}

func (g *gatewayLab) supplyRef(t *testing.T) (ports.SupplyWorkRef, *ports.SupplyJob, work.Digest) {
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
	return ref, job, uncertified
}

// refuseSupply releases a digest that no approval certified to the Kubernetes placement and offers the supply intake
// an approval signed by a key the installation does not trust. The intake must refuse it, and the operation must stay
// without signed work for the cluster.
func (g *gatewayLab) refuseSupply(t *testing.T) string {
	t.Helper()
	ref, job, uncertified := g.supplyRef(t)
	_, forger, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	proof := ports.OCIApproval{Platforms: []string{"linux/amd64"}}
	proof.Signature = ed25519.Sign(forger, must(attestation.OCIApprovalMessage(*job, proof.Platforms)))
	revision, err := g.intake.Finalize(g.lab.ctx, ports.SupplyResult{Ref: ref, OCI: &proof})
	if err == nil {
		t.Fatalf("supply intake registered revision %s for an approval of an untrusted key", revision)
	}
	if job = must(g.intake.Load(g.lab.ctx, ref)); job == nil || job.Ready {
		t.Fatalf("the refused supply became ready: %+v", job)
	}
	t.Logf("제품 거부: 승인되지 않은 digest %s의 공급 결과를 신뢰하지 않는 키 서명으로 제출 -> 공급 접수 거부(%s)", uncertified, errcode.Of(err))
	return string(errcode.Of(err))
}

// acceptSupply is the control of the supply cell: the same waiting release, approved with the installation's key,
// registers its revision. It runs last, after the refusal's unchanged state was confirmed.
func (g *gatewayLab) acceptSupply(t *testing.T) {
	t.Helper()
	ref := ports.SupplyWorkRef{Organization: r2ID(r2Org), Operation: model.OperationID(must(work.ParseID(g.supplied))), TrustGeneration: 1}
	job := must(g.intake.Load(g.lab.ctx, ref))
	proof := ports.OCIApproval{Platforms: []string{"linux/amd64"}}
	proof.Signature = ed25519.Sign(g.key, must(attestation.OCIApprovalMessage(*job, proof.Platforms)))
	revision, err := g.intake.Finalize(g.lab.ctx, ports.SupplyResult{Ref: ref, OCI: &proof})
	if err != nil {
		t.Fatalf("supply intake refused the installation's approval of the same release: %v", err)
	}
	t.Logf("대조군: 같은 릴리스를 설치가 신뢰하는 키로 승인 -> 리비전 %s 등록", revision)
}

// gatewayShared names the cells that the TestGateway* tests bind; the Docker-only tests leave them out.
func gatewayShared(suite, id string) bool {
	for _, cells := range [][]gatewayAdvisory{gatewayHostAdvisories, gatewayRouteAdvisories, gatewayReleaseAdvisories} {
		if slices.ContainsFunc(cells, func(tc gatewayAdvisory) bool { return tc.suite == suite && tc.id == id }) {
			return true
		}
	}
	return false
}

// runGatewayAdvisories binds v0.1 runtime cells on the disposable k3s Gateway profile next to a DinD Docker lab. Each
// cell refuses the advisory on DinD with its Docker effect. On the K side the product first issues a restart to the
// Kubernetes placement as the control of K issuance, then the cell's minimal pair: the control request is accepted
// and the attack, which differs in the one attack attribute, is refused by the first check specific to the advisory.
// The cluster objects, the operator route and Gateway, the Docker workloads, what the Gateway serves and every issued
// work stay as they were. The K effect line carries the restart, the refusal and both states so that the ledger binds
// the K effect to the observation rather than to the sentence. It needs CODENAME_TEST_K3S_PRODUCT=1
// test/integration/kubernetes/run.sh isolated gateway.
func runGatewayAdvisories(t *testing.T, cells []gatewayAdvisory, prepare ...func(*gatewayLab)) {
	g := openGatewayLab(t)
	for _, step := range prepare {
		step(g)
	}
	edge := openRouteEdgeLab(t, "gateway-advisory")
	d := &gatewayDocker{edge: edge, node: edge.nodes[2]}
	d.control = pinned(d.node, 0x90, 10, edge.digest, 5, 1)
	apply(t, d.node, d.control)
	onlyReplica(t, d.node, d.control, true)
	d.state = readDockerAdvisoryState(d.node)
	for _, tc := range cells {
		t.Run(tc.suite+"/"+tc.id+"/v0.1 런타임", func(t *testing.T) {
			g.within(t)
			g.supplied, g.refused = "", ""
			t.Log("방어 지도: " + tc.defense)
			control, signed := g.issue(t)
			cluster, issued := g.snapshot()
			tc.d(t, d)
			code := tc.k(t, g)
			after, reissued := g.snapshot()
			if !slices.Equal(cluster, after) || issued != reissued {
				t.Fatalf("the refused request changed the Kubernetes placement, the Docker workloads or issued work:\nbefore %q %s\nafter  %q %s",
					cluster, issued, after, reissued)
			}
			if body := g.serve(gatewayRouteHost, http.StatusOK); string(body) != string(g.served) {
				t.Fatal("the refused request changed what the Gateway serves")
			}
			if code != "" {
				before, now := sha256.Sum256([]byte(strings.Join(cluster, "\n"))), sha256.Sum256([]byte(strings.Join(after, "\n")))
				line := fmt.Sprintf("runtime effect K Gateway: control=%s signed=%d refused=%s cluster=%x=%x work=%s=%s",
					control, signed, code, before, now, issued, reissued)
				if g.refused != "" {
					line += " refused_operation=" + g.refused
				}
				t.Log(line)
				// A cell whose first check is the CP stops before the signer: the issued work it measured is unchanged.
				if strings.Contains(tc.defense, "(나) CP") {
					t.Logf("runtime dispatch: issued=%s=%s", issued, reissued)
				}
			}
			if tc.after != nil {
				tc.after(t, g)
			}
		})
	}
}

// TestGatewayHostAdvisories binds the route host cells.
func TestGatewayHostAdvisories(t *testing.T) { runGatewayAdvisories(t, gatewayHostAdvisories) }

// TestGatewayRouteAdvisories binds the route ownership, name, backend, group and action kind cells.
func TestGatewayRouteAdvisories(t *testing.T) { runGatewayAdvisories(t, gatewayRouteAdvisories) }

// TestGatewayReleaseAdvisories binds the release cells; the supply control runs last because it registers a revision.
func TestGatewayReleaseAdvisories(t *testing.T) {
	// The other application exists before any cell takes its snapshot, so declaring it is not a change of the cell.
	runGatewayAdvisories(t, gatewayReleaseAdvisories, func(g *gatewayLab) { g.otherPlacement() })
}
