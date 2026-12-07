//go:build integration

package kubernetes_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	apps "k8s.io/api/apps/v1"
	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	client "k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	adapter "github.com/codename-dev/codename/internal/adapters/kubernetes"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	planner "github.com/codename-dev/codename/internal/runtimeplan/kubernetes"
	"github.com/codename-dev/codename/internal/testkit"
	runtimeconformance "github.com/codename-dev/codename/test/integration/runtime"
)

const hostname = "route.r3b.test"

// clusterReaders counts the top-level tests that run beside TestRuntimeOnK3s
// and verify the cluster-wide admission policies and Gateway on every write.
// Each registers before t.Parallel, so the count is complete before any
// parallel test resumes.
var clusterReaders sync.WaitGroup

// shareCluster runs the calling test beside TestRuntimeOnK3s, which waits for
// it before changing cluster-wide state.
func shareCluster(t *testing.T) {
	t.Helper()
	clusterReaders.Add(1)
	t.Cleanup(clusterReaders.Done)
	t.Parallel()
}

type connectorFixture struct {
	namespace  string
	adminREST  *rest.Config
	admin      client.Interface
	restricted *rest.Config
	connector  client.Interface
}

// openConnector opens the disposable namespace as admin and as the connector
// service account. The connector rate limit leaves rollout deadlines to k3s.
func openConnector(t *testing.T) connectorFixture {
	t.Helper()
	namespace := os.Getenv("R3B_NAMESPACE")
	if namespace == "" {
		t.Skip("run test/integration/kubernetes/run.sh for a disposable k3s fixture")
	}
	if !strings.HasPrefix(namespace, "cdn-it-") {
		t.Fatal("runtime fixture requires a cdn-it- namespace")
	}
	adminREST, admin, err := testkit.OpenK3s(os.Getenv("KUBECONFIG"))
	check(t, err)
	fixture, err := admin.CoreV1().Namespaces().Get(t.Context(), namespace, meta.GetOptions{})
	check(t, err)
	if fixture.Labels["codename.example/test-run"] != namespace {
		t.Fatal("runtime fixture namespace has no matching ownership label")
	}
	restricted, err := testkit.K3sServiceAccount(t.Context(), admin, adminREST, namespace, os.Getenv("R3B_CONNECTOR"))
	check(t, err)
	restricted.QPS, restricted.Burst = 50, 100
	connector, err := client.NewForConfig(restricted)
	check(t, err)
	return connectorFixture{namespace: namespace, adminREST: adminREST, admin: admin, restricted: restricted, connector: connector}
}

func TestRuntimeOnK3s(t *testing.T) {
	fixture := openConnector(t)
	t.Parallel()
	namespace, adminREST, admin, restricted, connector := fixture.namespace, fixture.adminREST, fixture.admin, fixture.restricted, fixture.connector

	enforceBoundaries(t, admin, connector, namespace)
	enforceEvidenceRBAC(t, connector, namespace)
	config := runtimeConfig(t, admin, namespace)
	executor, err := adapter.New(restricted, config)
	check(t, err)
	placement := fixturePlacement(config.Target)
	configureReferenceFixture(t, &placement)
	assertObservationOnly(t, restricted, config, placement)
	configureNodeRequirements(&placement)
	assertUnsupported(t, executor, connector, namespace, placement)
	assertForeignService(t, executor, admin, namespace, placement)
	if wanted := os.Getenv("R3B_MATCH_NODE"); wanted != "" {
		t.Run("CT-SCALE-01/RejectUnsupported", func(t *testing.T) {
			testNodeRequirementRejections(t, executor, admin, config, placement)
		})
	}
	deploy(t, executor, connector, config, placement)
	if !t.Failed() && config.Profile == runtime.ProfileGateway {
		t.Run("CT-LC-06 rolling restart", func(t *testing.T) {
			placement.Resource = testRestart(t, admin, restricted, config, placement)
		})
	}
	if !t.Failed() {
		if wanted := os.Getenv("R3B_MATCH_NODE"); wanted != "" {
			t.Run("CT-SCALE-01/MatchingNode", func(t *testing.T) {
				testSelectedNode(t, admin, config.Namespace, placement, wanted, os.Getenv("R3B_OTHER_NODE"))
			})
		}
	}
	if !t.Failed() {
		testCandidateRollout(t, restricted, admin, connector, config, executor, placement)
	}
	if !t.Failed() {
		// The admission and Gateway checks below change state that every
		// parallel connector write verifies first.
		clusterReaders.Wait()
		testAdmissionBoundary(t, admin, connector, config.Namespace, placement.Resource)
	}
	if !t.Failed() && config.Profile == runtime.ProfileGateway {
		t.Run("IR3-B-01/CrossNamespaceGateway", func(t *testing.T) {
			testOperatorGateway(t, adminREST, restricted, admin, config, executor, placement)
		})
	}
}

func enforceBoundaries(t *testing.T, admin, limited client.Interface, ns string) {
	t.Helper()
	_, err := limited.AppsV1().Deployments("default").Create(t.Context(), &apps.Deployment{
		ObjectMeta: meta.ObjectMeta{Name: ns + "-denied"},
	}, meta.CreateOptions{DryRun: []string{meta.DryRunAll}})
	requireForbidden(t, err, "cross-namespace deployment")
	_, err = limited.CoreV1().Secrets(ns).Get(t.Context(), "r3b-tls", meta.GetOptions{})
	requireForbidden(t, err, "operator TLS secret")
	_, err = limited.RbacV1().ClusterRoles().Get(t.Context(), "cluster-admin", meta.GetOptions{})
	requireForbidden(t, err, "cluster RBAC")
	_, err = admin.CoreV1().Pods(ns).Create(t.Context(), &core.Pod{
		ObjectMeta: meta.ObjectMeta{Name: ns + "-psa"},
		Spec: core.PodSpec{Containers: []core.Container{{
			Name: "denied", Image: testkit.OCIImage,
			SecurityContext: &core.SecurityContext{Privileged: new(true)},
		}}},
	}, meta.CreateOptions{DryRun: []string{meta.DryRunAll}})
	requireForbidden(t, err, "PSA privileged pod")
	if !strings.Contains(err.Error(), "violates PodSecurity") {
		t.Fatalf("expected PSA denial: %v", err)
	}
}

func requireForbidden(t *testing.T, err error, action string) {
	t.Helper()
	if !apierrors.IsForbidden(err) {
		t.Fatalf("%s: expected Forbidden, got %v", action, err)
	}
}

func runtimeConfig(t *testing.T, admin client.Interface, ns string) adapter.Config {
	t.Helper()
	profile := os.Getenv("R3B_PROFILE")
	controller := "traefik.io/ingress-controller"
	if profile == runtime.ProfileGateway {
		controller = "traefik.io/gateway-controller"
	}
	if os.Getenv("R3B_ENCRYPTION_VERIFIED") == "" {
		t.Log("host encryption evidence is simulated for fixture writes")
	}
	return adapter.Config{
		Target:       work.TargetRef{Kind: work.RuntimeKubernetes, TargetID: work.ID{1}, AgentID: work.ID{2}},
		Installation: work.ID{3}, Namespace: ns, Profile: profile, EnableExperimentalIngress: profile == runtime.ProfileIngress,
		Class: ns, Controller: controller, GatewayName: "r3b-gateway", GatewayListener: "websecure", Listener: "websecure", TLSSecret: "r3b-tls",
		GatewayNamespace: os.Getenv("R3B_GATEWAY_NAMESPACE"),
		Evidence: func(context.Context, runtime.TargetRef) adapter.Evidence {
			return adapter.Evidence{
				ExpiresAt: time.Now().Add(time.Minute), NetworkPolicyEnforced: os.Getenv("R3B_CNI_VERIFIED") == "1",
				SecretsEncrypted: true, RestrictedRBAC: true, CertificateReady: true, IngressControllerReady: true,
			}
		},
		Probe: newHTTPSProbe(t, admin, ns),
	}
}

func fixturePlacement(target work.TargetRef) runtime.ResolvedPlacement {
	image := work.Digest{
		0x20, 0x06, 0x89, 0x79, 0x0a, 0x0a, 0x0e, 0xa4,
		0x8c, 0xa4, 0x59, 0x92, 0xe0, 0x45, 0x0b, 0xc2,
		0x6c, 0xca, 0xb5, 0x30, 0x73, 0x75, 0xb4, 0x1c,
		0x84, 0xdf, 0xc4, 0xf2, 0x47, 0x59, 0x37, 0xab,
	}
	return runtime.ResolvedPlacement{
		Resource: work.ResourceRef{ID: work.ID{4}, Generation: 1, Fence: 1},
		Target:   target, ApplicationID: work.ID{4}, RevisionID: work.ID{5}, ImageDigest: image,
		Kubernetes: &runtime.KubernetesPlacement{
			Repository: "docker.io/traefik/whoami", Replicas: 1, Port: 80,
		},
	}
}

func assertObservationOnly(t *testing.T, limited *rest.Config, config adapter.Config, placement runtime.ResolvedPlacement) {
	t.Helper()
	config.Evidence = nil
	assertUnverifiedTargetWritesRejected(t, limited, config, placement)
}

func assertUnverifiedTargetWritesRejected(t *testing.T, limited *rest.Config, config adapter.Config, placement runtime.ResolvedPlacement) {
	t.Helper()
	view, err := adapter.New(limited, config)
	check(t, err)
	observation, err := view.Observe(t.Context(), config.Target, placement.Resource)
	check(t, err)
	if observation.Ready || observation.Kubernetes == nil || len(observation.Kubernetes.Capabilities.Diagnostics) == 0 {
		t.Fatalf("expected observation-only capability: %+v", observation)
	}
	ready := observationWithCapability(config.Target, config.Profile)
	plan, err := (planner.Planner{}).Plan(placement, ready)
	check(t, err)
	receipt, err := view.Apply(t.Context(), envelope(t, config.Target, plan.Actions[0]))
	if !errors.Is(err, runtime.ErrObservationOnly) || errcode.Of(err) != errcode.RUN002 || receipt.Outcome != runtime.OutcomeRejected {
		t.Fatalf("expected observation-only rejection, got %+v %v", receipt, err)
	}
	limitedAPI, err := client.NewForConfig(limited)
	check(t, err)
	assertMissingDeployment(t, limitedAPI, config.Namespace, placement.Resource)
}

func assertUnsupported(t *testing.T, executor *adapter.Executor, limited client.Interface, ns string, placement runtime.ResolvedPlacement) {
	t.Helper()
	settings := *placement.Kubernetes
	placement.Kubernetes = &settings
	placement.Kubernetes.ExclusiveVolume = true
	placement.Kubernetes.FixedNode = "fixed"
	placement.Kubernetes.SingleWriter = true
	observation, err := executor.Observe(t.Context(), placement.Target, placement.Resource)
	check(t, err)
	result, err := (planner.Planner{}).Plan(placement, observation)
	if !errors.Is(err, runtime.ErrUnsupported) || len(result.Actions) != 0 {
		t.Fatalf("expected no effects: %+v %v", result, err)
	}
	assertMissingDeployment(t, limited, ns, placement.Resource)
}

func assertForeignService(t *testing.T, executor *adapter.Executor, admin client.Interface, ns string, placement runtime.ResolvedPlacement) {
	t.Helper()
	placement.Resource.ID = work.ID{8}
	name := objectName(placement.Resource)
	services := admin.CoreV1().Services(ns)
	foreign, err := services.Create(t.Context(), &core.Service{
		ObjectMeta: meta.ObjectMeta{Name: name},
		Spec:       core.ServiceSpec{Ports: []core.ServicePort{{Port: 80}}},
	}, meta.CreateOptions{})
	check(t, err)
	capabilities, err := executor.Capabilities(t.Context(), placement.Target)
	check(t, err)
	result, err := (planner.Planner{}).Plan(placement, runtime.Observation{Target: placement.Target, Kubernetes: &runtime.KubernetesObservation{Capabilities: capabilities}})
	check(t, err)
	receipt, err := executor.Apply(t.Context(), envelope(t, placement.Target, result.Actions[0]))
	if !errors.Is(err, adapter.ErrForeignResource) || receipt.Outcome != runtime.OutcomeRejected {
		t.Fatalf("expected foreign resource rejection: %+v %v", receipt, err)
	}
	current, err := services.Get(t.Context(), name, meta.GetOptions{})
	check(t, err)
	if current.ResourceVersion != foreign.ResourceVersion {
		t.Fatal("foreign service changed")
	}
	assertMissingDeployment(t, admin, ns, placement.Resource)
}

func observationWithCapability(target runtime.TargetRef, profile string) runtime.Observation {
	return runtime.Observation{
		Target: target, Kubernetes: &runtime.KubernetesObservation{
			Capabilities: runtime.CapabilitySet{Runtime: target.Kind, RoutingProfile: profile},
		},
	}
}

func deploy(t *testing.T, executor *adapter.Executor, limited client.Interface, config adapter.Config, placement runtime.ResolvedPlacement) {
	t.Helper()
	start := time.Now()
	if !t.Run("IR3-D-01", func(t *testing.T) { checkConformance(t, executor, config, placement) }) {
		return
	}
	waitForRollout(t, executor, placement)
	t.Logf("%s %s: restricted connector applied resources and observed CA/DNS-validated HTTPS after %s",
		config.Namespace, config.Profile, time.Since(start).Round(time.Millisecond))
	service, err := limited.CoreV1().Services(config.Namespace).Get(t.Context(), objectName(placement.Resource), meta.GetOptions{})
	check(t, err)
	_, err = limited.CoreV1().Services(config.Namespace).Patch(t.Context(), service.Name, types.MergePatchType,
		[]byte(`{"metadata":{"annotations":{"fixture.example/keep":"yes"}}}`), meta.PatchOptions{FieldManager: "r3b-other"})
	check(t, err)
	current, err := limited.CoreV1().Services(config.Namespace).Get(t.Context(), service.Name, meta.GetOptions{})
	check(t, err)
	if current.Annotations["fixture.example/keep"] != "yes" {
		t.Fatal("Service did not preserve an external annotation")
	}
}

func checkConformance(t *testing.T, executor *adapter.Executor, config adapter.Config, placement runtime.ResolvedPlacement) {
	t.Helper()
	api := "networking.k8s.io/v1"
	var gatewayHostname string
	var routes []work.TypedAction
	if config.Profile == runtime.ProfileGateway {
		api = "gateway.networking.k8s.io/v1"
		gatewayHostname = hostname
		routes = []work.TypedAction{gatewayRouteAction(t, executor, placement, hostname)}
		routedPlacements.Store(placement.Resource.ID, true)
	}
	runtimeconformance.Run(t, runtimeconformance.Fixture{
		Planner: planner.Planner{}, Executor: executor, Placement: placement,
		WorkKey: work.WorkKey{
			InstallationID: config.Installation, OrganizationID: work.ID{6}, OperationID: work.ID{7}, TargetID: placement.Target.TargetID,
		},
		WantCapabilities: runtime.CapabilitySet{
			Runtime: work.RuntimeKubernetes, Restart: true, Version: "v1.37.2+k3s1", APIVersion: "v1",
			RoutingProfile: config.Profile, Controller: config.Controller, Class: config.Class, APIs: []string{api},
			GatewayHostname: gatewayHostname,
		},
		WantActions: []work.ActionKind{work.ActionEnsureRevision, work.ActionEnsureRevision},
		Routes:      routes,
		// An ingress connector issues no route, so nothing serves it publicly.
		RequireReady: config.Profile == runtime.ProfileGateway,
		Timeout:      90 * time.Second,
	})
}

func applyAndWait(t *testing.T, executor *adapter.Executor, placement runtime.ResolvedPlacement) {
	t.Helper()
	observation, err := executor.Observe(t.Context(), placement.Target, placement.Resource)
	check(t, err)
	plan, err := (planner.Planner{}).Plan(placement, observation)
	check(t, err)
	for _, action := range plan.Actions {
		input := envelope(t, placement.Target, action)
		receipt, err := executor.Apply(t.Context(), input)
		check(t, err)
		if receipt.Outcome != runtime.OutcomeObserved || receipt.ObservedAt.IsZero() {
			t.Fatalf("missing apply acknowledgment: %+v", receipt)
		}
	}
	waitForRollout(t, executor, placement)
}

func waitForRollout(t *testing.T, executor *adapter.Executor, placement runtime.ResolvedPlacement) runtime.Observation {
	t.Helper()
	var last runtime.Observation
	var lastErr error
	err := wait.PollUntilContextTimeout(t.Context(), 250*time.Millisecond, 90*time.Second, true,
		func(ctx context.Context) (bool, error) {
			observed, err := executor.Observe(ctx, placement.Target, placement.Resource)
			lastErr = err
			if err == nil {
				last = observed
			}
			return err == nil && serving(placement, observed) && observed.RevisionID == placement.RevisionID, nil
		})
	if err != nil {
		t.Fatalf("last observation: %+v, Kubernetes: %+v, error: %v: %v", last, last.Kubernetes, lastErr, err)
	}
	return last
}

// serving reports a ready revision: a routed placement serves its route, and
// a placement without a route only reports its revision ready.
func serving(placement runtime.ResolvedPlacement, observed runtime.Observation) bool {
	_, routed := routedPlacements.Load(placement.Resource.ID)
	return observed.Ready || (!routed && slices.Contains(observed.Conditions, work.ResourceReady))
}

func objectName(ref runtime.ResourceRef) string {
	return "cn-" + ref.ID.String()
}

// routedPlacements holds the placements whose route resource a test applied.
// Only those report public serving; the others are ready when their revision is.
var routedPlacements sync.Map

// routeResource is the fixture route resource of a placement. A K Gateway
// route is its own resource (D-029 supplement); deployment plans never carry it.
func routeResource(placement runtime.ResolvedPlacement) runtime.ResourceRef {
	id := placement.Resource.ID
	id[15] ^= 0x52
	return runtime.ResourceRef{ID: id, Generation: 1, Fence: 1}
}

// gatewayRouteAction is the route the signer issues for the placement: its
// stable Service, the http port by name and the connector's approved listener.
func gatewayRouteAction(t *testing.T, executor *adapter.Executor, placement runtime.ResolvedPlacement, host string) runtime.KubernetesRoute {
	t.Helper()
	parent := executor.GatewayParent()
	action, err := runtime.NewKubernetesRoute(runtime.KubernetesRouteSpec{
		Ref: routeResource(placement), Placement: placement.Resource.ID, PortName: "http",
		Hostname: runtime.ApprovedHostname(host), Namespace: os.Getenv("R3B_NAMESPACE"), Parent: parent,
	})
	check(t, err)
	return action
}

// applyGatewayRoute applies the placement's route resource and requires an
// observed receipt.
func applyGatewayRoute(t *testing.T, executor *adapter.Executor, placement runtime.ResolvedPlacement, host string) {
	t.Helper()
	receipt, err := executor.Apply(t.Context(), envelope(t, placement.Target, gatewayRouteAction(t, executor, placement, host)))
	if err != nil || receipt.Outcome != runtime.OutcomeObserved {
		t.Fatalf("route resource apply: %+v %v", receipt, err)
	}
	routedPlacements.Store(placement.Resource.ID, true)
}

func assertMissingDeployment(t *testing.T, kube client.Interface, ns string, resource runtime.ResourceRef) {
	t.Helper()
	deployments, err := kube.AppsV1().Deployments(ns).List(t.Context(), meta.ListOptions{LabelSelector: "codename.example/resource=" + resource.ID.String()})
	check(t, err)
	if len(deployments.Items) != 0 {
		t.Fatalf("expected no deployment effects, found %d", len(deployments.Items))
	}
}

func envelope(t *testing.T, target runtime.TargetRef, action work.TypedAction) runtime.VerifiedEnvelope {
	t.Helper()
	result, err := runtime.BindVerifiedEnvelope(work.WorkKey{
		InstallationID: work.ID{3}, OrganizationID: work.ID{6}, OperationID: work.ID{7}, TargetID: target.TargetID,
	}, target, action, work.Digest{1})
	check(t, err)
	return result
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

type httpsProbe struct {
	client       *http.Client
	endpoint     string
	forwardState string
	pods         client.Interface
	namespace    string
}

func newHTTPSProbe(t *testing.T, admin client.Interface, namespace string) httpsProbe {
	t.Helper()
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(os.Getenv("R3B_CA"))) {
		t.Fatal("fixture CA is missing")
	}
	transport := &http.Transport{
		// Each sample sees the router currently bound to a fresh TLS connection.
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12, ServerName: hostname, RootCAs: roots},
	}
	t.Cleanup(transport.CloseIdleConnections)
	return httpsProbe{
		client:       &http.Client{Transport: transport, Timeout: 2 * time.Second, CheckRedirect: noRedirect},
		endpoint:     "https://127.0.0.1:" + os.Getenv("R3B_PORT") + "/",
		forwardState: os.Getenv("R3B_PORT_FORWARD_STATE"),
		pods:         admin, namespace: namespace,
	}
}

func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

func (httpsProbe) ProbePrivate(context.Context, runtime.ApprovedEndpoint) (runtime.Connectivity, error) {
	return runtime.Connectivity{}, errors.New("private probe is unused")
}

func (p httpsProbe) ProbePublic(ctx context.Context, host runtime.ApprovedHostname, expected runtime.ExpectedService) (runtime.PublicProbe, error) {
	if host != hostname || expected.Path != "/" {
		return runtime.PublicProbe{}, errors.New("unexpected fixture route")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.endpoint, nil)
	if err != nil {
		return runtime.PublicProbe{}, err
	}
	req.Host = hostname
	response, _, err := p.do(req)
	if err != nil {
		var mismatch x509.HostnameError
		// The Ingress can exist before Traefik has loaded its TLS configuration.
		// Until then the generated fallback certificate indicates an unready route.
		if errors.As(err, &mismatch) && len(mismatch.Certificate.DNSNames) == 1 &&
			strings.HasSuffix(mismatch.Certificate.DNSNames[0], ".traefik.default") {
			return runtime.PublicProbe{}, nil
		}
		return runtime.PublicProbe{}, err
	}
	_, err = io.Copy(io.Discard, io.LimitReader(response.Body, 8192))
	return runtime.PublicProbe{
		Connectivity: runtime.Connectivity{Reachable: err == nil, CheckedAt: time.Now()},
		TLSValid:     response.TLS != nil && len(response.TLS.VerifiedChains) > 0,
		StatusCode:   response.StatusCode,
	}, errors.Join(err, response.Body.Close())
}

func configureNodeRequirements(placement *runtime.ResolvedPlacement) {
	if os.Getenv("R3B_MATCH_NODE") != "" {
		placement.Kubernetes.NodeRequirements = []runtime.KubernetesNodeRequirement{
			{Key: testPlacementLabel, Value: "workload", Operator: runtime.KubernetesNodeEquals},
		}
	}
}
