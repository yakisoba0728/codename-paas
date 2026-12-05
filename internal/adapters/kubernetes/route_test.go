package kubernetes

import (
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"

	core "k8s.io/api/core/v1"
	gateway "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

// servedPlacement applies and readies the fixture revision so its stable
// Service can back a route.
func servedPlacement(t *testing.T) (*Executor, *apiFixture, runtime.ResourceRef) {
	t.Helper()
	executor, server := fixtureExecutor(t, runtime.ProfileGateway)
	ref := fixtureRef()
	revision := runtime.KubernetesRevisionSpec{Ref: ref, RevisionID: work.ID{9}, Repository: "registry.example/app",
		Digest: work.Digest{7}, Port: 8080, Replicas: 1}
	checkApply(t, executor, revisionAction(t, revision))
	server.setStatus(t, appPath+"/"+revisionDeploymentName(ref.ID, revision.RevisionID), `{"observedGeneration":1,"replicas":1,"readyReplicas":1,"updatedReplicas":1,"availableReplicas":1}`)
	server.seedReadyEndpoint(t, executor, revision)
	return executor, server, ref
}

func storedRoute(t *testing.T, server *apiFixture, path string) *gateway.HTTPRoute {
	t.Helper()
	server.mu.Lock()
	body := server.objects[path]
	server.mu.Unlock()
	if body == "" {
		return nil
	}
	var route gateway.HTTPRoute
	if err := json.Unmarshal([]byte(body), &route); err != nil {
		t.Fatal(err)
	}
	return &route
}

// T-KR3: the route resource owns one HTTPRoute on the signed parent, its port
// is resolved by name, and removal deletes only that object.
func TestGatewayRouteResourceLifecycle(t *testing.T) {
	executor, server, ref := servedPlacement(t)
	spec := gatewayRoute(ref.ID, "http")
	path := routePath + "/" + executor.metadata(spec.Ref).Name
	checkApply(t, executor, routeAction(t, spec))
	route := storedRoute(t, server, path)
	if route == nil {
		t.Fatal("route resource wrote no HTTPRoute")
	}
	parent := route.Spec.ParentRefs
	backend := route.Spec.Rules[0].BackendRefs[0]
	if route.Labels[domain+"resource"] != spec.Ref.ID.String() || route.Labels[backendKey] != ref.ID.String() ||
		len(parent) != 1 || string(parent[0].Name) != "fixture" || string(*parent[0].Namespace) != "operator" ||
		string(*parent[0].SectionName) != "https" || len(route.Spec.Hostnames) != 1 || route.Spec.Hostnames[0] != "app.test" ||
		string(backend.Name) != executor.metadata(ref).Name || backend.Port == nil || *backend.Port != 8080 {
		t.Fatalf("unexpected HTTPRoute: %+v", route)
	}
	routes, err := executor.ownedRoutes(t.Context(), executor.metadata(ref).Name, ref.ID, []core.ServicePort{{Name: "http", Port: 8080}})
	if err != nil || len(routes) != 1 || routes[0].portName != "http" || routes[0].host != "app.test" {
		t.Fatalf("SHIFT did not find the owned route: %+v %v", routes, err)
	}

	removal := spec
	removal.Ref.Generation, removal.Ref.Fence = 2, 2
	removal.Remove, removal.Placement, removal.PortName = true, work.ID{}, ""
	checkApply(t, executor, routeAction(t, removal))
	if storedRoute(t, server, path) != nil || server.deletes != 1 {
		t.Fatal("removal kept the route resource's HTTPRoute")
	}
	removal.Ref.Generation, removal.Ref.Fence = 3, 3
	checkApply(t, executor, routeAction(t, removal))
}

// T-KR3 and T-KR12: a port name the stable Service does not serve and a
// foreign object under the route's name are refused before any route write.
func TestGatewayRouteRejectsUnknownPortAndForeignRoute(t *testing.T) {
	executor, server, ref := servedPlacement(t)
	posts, patches := server.counts()
	spec := gatewayRoute(ref.ID, "metrics")
	receipt, err := executor.Apply(t.Context(), bound(t, executor, routeAction(t, spec)))
	if !errors.Is(err, errcode.REQ006) || receipt.Outcome != runtime.OutcomeRejected {
		t.Fatalf("unknown port name: %+v %v", receipt, err)
	}
	spec = gatewayRoute(ref.ID, "http")
	path := routePath + "/" + executor.metadata(spec.Ref).Name
	server.put(path, `{"kind":"HTTPRoute","apiVersion":"gateway.networking.k8s.io/v1","metadata":{"name":"`+
		executor.metadata(spec.Ref).Name+`","namespace":"fixture","resourceVersion":"7","labels":{"app":"other"}}}`)
	receipt, err = executor.Apply(t.Context(), bound(t, executor, routeAction(t, spec)))
	if !errors.Is(err, ErrForeignResource) || receipt.Outcome != runtime.OutcomeRejected {
		t.Fatalf("foreign HTTPRoute: %+v %v", receipt, err)
	}
	if p, q := server.counts(); p != posts || q != patches {
		t.Fatalf("refused routes wrote: %d POST, %d PATCH", p-posts, q-patches)
	}
}

// T-KR7(b) and T-KR12: a host outside the verified listener hostname is
// refused by applyVerified and writes nothing.
func TestGatewayRouteOutsideListenerHost(t *testing.T) {
	executor, server, ref := servedPlacement(t)
	posts, patches := server.counts()
	spec := gatewayRoute(ref.ID, "http")
	spec.Hostname = "app.example"
	receipt, err := executor.Apply(t.Context(), bound(t, executor, routeAction(t, spec)))
	if !errors.Is(err, errcode.RUN002) || receipt.Outcome != runtime.OutcomeRejected {
		t.Fatalf("host outside the listener: %+v %v", receipt, err)
	}
	if p, q := server.counts(); p != posts || q != patches {
		t.Fatalf("host outside the listener wrote: %d POST, %d PATCH", p-posts, q-patches)
	}
	// The removal of that route writes no host and still succeeds.
	spec.Ref.Generation, spec.Ref.Fence = 2, 2
	spec.Remove, spec.Placement, spec.PortName = true, work.ID{}, ""
	checkApply(t, executor, routeAction(t, spec))
	if p, q := server.counts(); p != posts || q != patches || server.deletes != 0 {
		t.Fatalf("removal outside the listener wrote: %d POST, %d PATCH, %d DELETE", p-posts, q-patches, server.deletes)
	}
}

// R-KR6: a route resource reports its own HTTPRoute instead of a missing
// placement. Ready needs the current generation's parent conditions, a
// programmed Gateway and the Host/SNI probe; a route carries no transition
// or address evidence.
func TestGatewayRouteObservation(t *testing.T) {
	executor, server, ref := servedPlacement(t)
	spec := gatewayRoute(ref.ID, "http")
	path := routePath + "/" + executor.metadata(spec.Ref).Name
	checkApply(t, executor, routeAction(t, spec))
	observe := func(ready bool) runtime.Observation {
		t.Helper()
		seen, err := executor.Observe(t.Context(), executor.config.Target, spec.Ref)
		if err != nil || seen.Resource != spec.Ref || seen.Edge == nil || seen.Edge.Resource != spec.Ref ||
			seen.Edge.Transition != nil || seen.RouteAddress != nil || seen.RevisionID != (work.ID{}) ||
			slices.Contains(seen.Conditions, work.ResourceMissing) || seen.Ready != ready ||
			seen.Edge.ReadyAt.IsZero() == ready || slices.Contains(seen.Conditions, work.ResourceServing) != ready {
			t.Fatalf("route observation, wanted Ready=%t: %+v %+v %v", ready, seen, seen.Edge, err)
		}
		return seen
	}
	observe(true)

	executor.config.Probe = probeResult{tls: true, code: http.StatusBadGateway}
	observe(false)
	executor.config.Probe = probeResult{tls: true, code: http.StatusOK}
	server.setStatus(t, path, strings.ReplaceAll(acceptedRouteStatus, `"observedGeneration":1`, `"observedGeneration":2`))
	observe(false)
	server.setStatus(t, path, acceptedRouteStatus)
	observe(true)

	removal := spec
	removal.Ref.Generation, removal.Ref.Fence = 2, 2
	removal.Remove, removal.Placement, removal.PortName = true, work.ID{}, ""
	checkApply(t, executor, routeAction(t, removal))
	seen, err := executor.Observe(t.Context(), executor.config.Target, removal.Ref)
	if err != nil || seen.Edge != nil || !slices.Contains(seen.Conditions, work.ResourceMissing) {
		t.Fatalf("removed route observation: %+v %v", seen, err)
	}
}

// T-KR2: on a Service with several ports, a port-name change updates the same
// HTTPRoute under the new generation and fence with the port resolved by its
// new name, and the earlier generation's envelope cannot write it back.
func TestGatewayRoutePortNameChange(t *testing.T) {
	executor, server := fixtureExecutor(t, runtime.ProfileGateway)
	ref := fixtureRef()
	revision := runtime.KubernetesRevisionSpec{Ref: ref, RevisionID: work.ID{9}, Repository: "registry.example/app",
		Digest: work.Digest{7}, Ports: []runtime.KubernetesPort{{Name: "http", Port: 8080}, {Name: "admin", Port: 9090}}, Replicas: 1}
	checkApply(t, executor, revisionAction(t, revision))
	server.setStatus(t, appPath+"/"+revisionDeploymentName(ref.ID, revision.RevisionID), `{"observedGeneration":1,"replicas":1,"readyReplicas":1,"updatedReplicas":1,"availableReplicas":1}`)
	server.seedReadyEndpoint(t, executor, revision)

	first := gatewayRoute(ref.ID, "http")
	path := routePath + "/" + executor.metadata(first.Ref).Name
	checkApply(t, executor, routeAction(t, first))
	created := storedRoute(t, server, path)
	if created == nil || *created.Spec.Rules[0].BackendRefs[0].Port != 8080 {
		t.Fatalf("the http port did not back the route: %+v", created)
	}
	posts, _ := server.counts()

	changed := first
	changed.Ref.Generation, changed.Ref.Fence = 2, 2
	changed.PortName = "admin"
	checkApply(t, executor, routeAction(t, changed))
	updated := storedRoute(t, server, path)
	if p, _ := server.counts(); p != posts || updated == nil || updated.Name != created.Name ||
		*updated.Spec.Rules[0].BackendRefs[0].Port != 9090 ||
		updated.Annotations[generationKey] != "2" || updated.Annotations[fenceKey] != "2" {
		t.Fatalf("the port-name change did not update the same HTTPRoute: %d new objects, %+v", p-posts, updated)
	}

	_, patches := server.counts()
	receipt, err := executor.Apply(t.Context(), bound(t, executor, routeAction(t, first)))
	if !errors.Is(err, ErrStaleResource) || !errors.Is(err, errcode.AGENT003) || receipt.Outcome != runtime.OutcomeRejected {
		t.Fatalf("the earlier generation's envelope returned %+v %v", receipt, err)
	}
	if _, q := server.counts(); q != patches || *storedRoute(t, server, path).Spec.Rules[0].BackendRefs[0].Port != 9090 {
		t.Fatal("the earlier generation's envelope wrote the HTTPRoute back")
	}
}

// T-KR11: a human retry of a held route delivers the same route work again.
// The connector creates no second object: its server-side apply of the same
// fields leaves the one HTTPRoute of that generation and fence as it was.
func TestGatewayRouteRetryWritesOnce(t *testing.T) {
	executor, server, ref := servedPlacement(t)
	spec := gatewayRoute(ref.ID, "http")
	path := routePath + "/" + executor.metadata(spec.Ref).Name
	checkApply(t, executor, routeAction(t, spec))
	first := storedRoute(t, server, path)
	posts, _ := server.counts()
	checkApply(t, executor, routeAction(t, spec))
	again := storedRoute(t, server, path)
	if p, _ := server.counts(); p != posts || again == nil || again.Name != first.Name || again.UID != first.UID ||
		!maps.Equal(again.Annotations, first.Annotations) || !reflect.DeepEqual(again.Spec, first.Spec) {
		t.Fatalf("the retried route work changed the HTTPRoute: %d POST, %+v", p-posts, again)
	}
}
