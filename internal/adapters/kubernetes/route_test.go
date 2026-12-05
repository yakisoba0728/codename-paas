package kubernetes

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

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

// racingProbe fails the route confirmation and, at its first probe, lets
// race write the route as another client would.
type racingProbe struct {
	probeResult
	race func()
}

func (p racingProbe) ProbePublic(ctx context.Context, host runtime.ApprovedHostname, service runtime.ExpectedService) (runtime.PublicProbe, error) {
	p.race()
	return p.probeResult.ProbePublic(ctx, host, service)
}

// failRouteConfirmation makes every route confirmation fail within a second.
func failRouteConfirmation(executor *Executor) {
	executor.config.RolloutTimeout = time.Second
	executor.config.Probe = probeResult{tls: true, code: http.StatusBadGateway}
}

func requireRouteReceipt(t *testing.T, receipt runtime.Receipt, err error, outcome runtime.Outcome, code errcode.Code) {
	t.Helper()
	if receipt.Outcome != outcome || receipt.Code != string(code) || errcode.Of(err) != code {
		t.Fatalf("wanted %v %s, got %+v %v", outcome, code, receipt, err)
	}
}

// T-KR14(a) and (b), R-KR12: a route whose confirmation fails is restored in
// the same Apply. A created HTTPRoute is deleted; a changed one gets the
// previous generation's spec and marks back. A restore read back as the
// starting state is Rejected with E-ROUTE-002.
func TestGatewayRouteConfirmFailureRestores(t *testing.T) {
	executor, server, ref := servedPlacement(t)
	served := executor.config.Probe
	spec := gatewayRoute(ref.ID, "http")
	path := routePath + "/" + executor.metadata(spec.Ref).Name

	// The Gateway controller writes the route status while it confirms,
	// which changes the resourceVersion but not what this Apply wrote.
	executor.config.RolloutTimeout = time.Second
	var statusWritten sync.Once
	executor.config.Probe = racingProbe{probeResult: probeResult{tls: true, code: http.StatusBadGateway}, race: func() {
		statusWritten.Do(func() {
			route := storedRoute(t, server, path)
			route.ResourceVersion = "77"
			server.putObject(t, path, route)
		})
	}}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	receipt, err := executor.Apply(ctx, bound(t, executor, routeAction(t, spec)))
	requireRouteReceipt(t, receipt, err, runtime.OutcomeRejected, errcode.ROUTE002)
	if storedRoute(t, server, path) != nil || server.deletes != 1 {
		t.Fatalf("a created route that failed its confirmation was left: %d deletes", server.deletes)
	}

	executor.config.Probe = served
	checkApply(t, executor, routeAction(t, spec))
	previous := storedRoute(t, server, path)
	changed := spec
	changed.Ref.Generation, changed.Ref.Fence = 2, 2
	changed.Hostname = "changed.app.test"
	failRouteConfirmation(executor)
	posts, patches := server.counts()
	receipt, err = executor.Apply(ctx, bound(t, executor, routeAction(t, changed)))
	requireRouteReceipt(t, receipt, err, runtime.OutcomeRejected, errcode.ROUTE002)
	restored := storedRoute(t, server, path)
	if p, q := server.counts(); p != posts || q != patches+2 || restored == nil || restored.UID != previous.UID ||
		!reflect.DeepEqual(restored.Spec, previous.Spec) ||
		!maps.Equal(restored.Labels, previous.Labels) || !maps.Equal(restored.Annotations, previous.Annotations) {
		t.Fatalf("a changed route that failed its confirmation was not restored: %d POST, %d PATCH, %+v", p-posts, q-patches, restored)
	}
	// The previous host still serves.
	executor.config.Probe = served
	seen, err := executor.Observe(t.Context(), executor.config.Target, spec.Ref)
	if err != nil || !seen.Ready || seen.Resource.Generation != 1 {
		t.Fatalf("the restored route does not serve: %+v %v", seen, err)
	}

	// The confirmation ends five seconds before the Apply deadline, leaving
	// the restore its time inside the Apply.
	failRouteConfirmation(executor)
	executor.config.RolloutTimeout = time.Minute
	deadline, stop := context.WithTimeout(t.Context(), 7*time.Second)
	defer stop()
	started := time.Now()
	receipt, err = executor.Apply(deadline, bound(t, executor, routeAction(t, changed)))
	requireRouteReceipt(t, receipt, err, runtime.OutcomeRejected, errcode.ROUTE002)
	if took := time.Since(started); took < time.Second || took > 3*time.Second || !maps.Equal(storedRoute(t, server, path).Annotations, previous.Annotations) {
		t.Fatalf("the confirmation took %v of a 7s Apply", took)
	}
}

// R-KR12: the restore is detached from the caller. A caller cancelled while
// the confirmation fails still gets the created HTTPRoute deleted and read
// back, so the result is the restored E-ROUTE-002, not an unknown effect.
func TestGatewayRouteRestoreOutlivesCallerCancel(t *testing.T) {
	executor, server, ref := servedPlacement(t)
	spec := gatewayRoute(ref.ID, "http")
	path := routePath + "/" + executor.metadata(spec.Ref).Name
	executor.config.RolloutTimeout = time.Second
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	executor.config.Probe = racingProbe{probeResult: probeResult{tls: true, code: http.StatusBadGateway}, race: cancel}
	receipt, err := executor.Apply(ctx, bound(t, executor, routeAction(t, spec)))
	if ctx.Err() == nil {
		t.Fatal("the caller was not cancelled during the confirmation")
	}
	requireRouteReceipt(t, receipt, err, runtime.OutcomeRejected, errcode.ROUTE002)
	if storedRoute(t, server, path) != nil || server.deletes != 1 {
		t.Fatalf("a cancelled caller left the created route: %d deletes", server.deletes)
	}
}

// T-KR14(a), R-KR12: the Gateway controller writes the status of a created
// HTTPRoute before the connector's apply patch, so the patch conflicts and the
// Apply is retried. The retry reads the HTTPRoute the first attempt created,
// but the starting state is still that no HTTPRoute existed: the restore
// deletes it and the restored result is Rejected with E-ROUTE-002, not unknown.
func TestGatewayRouteRestoreAfterCreateConflict(t *testing.T) {
	executor, server, ref := servedPlacement(t)
	spec := gatewayRoute(ref.ID, "http")
	path := routePath + "/" + executor.metadata(spec.Ref).Name
	failRouteConfirmation(executor)
	server.statusAfterCreate = 1
	posts, patches := server.counts()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	receipt, err := executor.Apply(ctx, bound(t, executor, routeAction(t, spec)))
	requireRouteReceipt(t, receipt, err, runtime.OutcomeRejected, errcode.ROUTE002)
	p, q := server.counts()
	if storedRoute(t, server, path) != nil || server.deletes != 1 || p != posts+1 || q <= patches {
		t.Fatalf("a created route retried after a status write was not deleted: %d POST, %d PATCH, %d deletes, left %+v",
			p-posts, q-patches, server.deletes, storedRoute(t, server, path))
	}
}

// T-KR14(c), R-KR12: when another writer changes the HTTPRoute during the
// confirmation, the restore cannot prove the starting state and the result is
// unknown (E-WORK-002). The retry of the same route work applies the one
// HTTPRoute once and creates no second object.
func TestGatewayRouteRestoreConflictIsUnknown(t *testing.T) {
	executor, server, ref := servedPlacement(t)
	served := executor.config.Probe
	spec := gatewayRoute(ref.ID, "http")
	path := routePath + "/" + executor.metadata(spec.Ref).Name

	failRouteConfirmation(executor)
	var raced sync.Once
	executor.config.Probe = racingProbe{probeResult: probeResult{tls: true, code: http.StatusBadGateway}, race: func() {
		raced.Do(func() {
			route := storedRoute(t, server, path)
			route.ResourceVersion, route.Generation = "99", 2
			route.Spec.Hostnames = []gateway.Hostname{"other.app.test"}
			server.putObject(t, path, route)
		})
	}}
	receipt, err := executor.Apply(t.Context(), bound(t, executor, routeAction(t, spec)))
	requireRouteReceipt(t, receipt, err, runtime.OutcomeUnknown, errcode.WORK002)
	left := storedRoute(t, server, path)
	if left == nil || server.deletes != 0 || left.Annotations[generationKey] != "1" || left.Spec.Hostnames[0] != "other.app.test" {
		t.Fatalf("the unconfirmed restore changed the route: %d deletes, %+v", server.deletes, left)
	}

	executor.config.Probe = served
	posts, patches := server.counts()
	checkApply(t, executor, routeAction(t, spec))
	if p, q := server.counts(); p != posts || q != patches+1 {
		t.Fatalf("the retry wrote %d POST and %d PATCH", p-posts, q-patches)
	}
	// The retry writes the signed route over the other writer's change.
	if again := storedRoute(t, server, path); again == nil || again.UID != left.UID || len(again.Spec.Hostnames) != 1 ||
		string(again.Spec.Hostnames[0]) != string(spec.Hostname) || again.Annotations[generationKey] != "1" {
		t.Fatalf("the retry did not apply the signed HTTPRoute once: %+v", again)
	}

	// A restore the API server accepts but changes is not the starting state
	// either: only the read-back decides.
	failRouteConfirmation(executor)
	changed := spec
	changed.Ref.Generation, changed.Ref.Fence = 2, 2
	changed.Hostname = "changed.app.test"
	var admitted sync.Once
	executor.config.Probe = racingProbe{probeResult: probeResult{tls: true, code: http.StatusBadGateway}, race: func() {
		admitted.Do(func() {
			server.mu.Lock()
			defer server.mu.Unlock()
			server.admitPatch = func(metadata map[string]any) {
				metadata["annotations"].(map[string]any)["admission.example/mutated"] = "true"
			}
		})
	}}
	_, patches = server.counts()
	receipt, err = executor.Apply(t.Context(), bound(t, executor, routeAction(t, changed)))
	requireRouteReceipt(t, receipt, err, runtime.OutcomeUnknown, errcode.WORK002)
	if _, q := server.counts(); q != patches+2 {
		t.Fatalf("the change and its restore wrote %d PATCH", q-patches)
	}
}

// T-KR15, R-KR13: an experimental Ingress connector proves no ingress
// controller, as proveEvidence never does. Its first effect step, the revision
// prepare, and a SHIFT are refused before any write with E-RUN-002 and the
// ingress_controller diagnostic, and it writes no Deployment, Service or
// Ingress.
func TestExperimentalIngressConnectorRefusesEffects(t *testing.T) {
	executor, server := fixtureExecutor(t, runtime.ProfileIngress)
	executor.config.Evidence = func(context.Context, runtime.TargetRef) Evidence {
		return Evidence{ExpiresAt: time.Now().Add(time.Hour), NetworkPolicyEnforced: true, SecretsEncrypted: true,
			RestrictedRBAC: true, CertificateReady: true}
	}
	capabilities, err := executor.Capabilities(t.Context(), executor.config.Target)
	if err != nil || !slices.Contains(capabilities.Diagnostics, runtime.Diagnostic{Code: "unverified", Field: "ingress_controller"}) {
		t.Fatalf("the Ingress connector reports %+v %v", capabilities.Diagnostics, err)
	}
	ref := fixtureRef()
	revision := runtime.KubernetesRevisionSpec{Ref: ref, RevisionID: work.ID{9}, Repository: "registry.example/app",
		Digest: work.Digest{7}, Port: 8080, Replicas: 1}
	shift := revision
	shift.Stage = runtime.KubernetesShift
	for _, spec := range []runtime.KubernetesRevisionSpec{revision, shift} {
		receipt, err := executor.Apply(t.Context(), bound(t, executor, revisionAction(t, spec)))
		if !errors.Is(err, errcode.RUN002) || receipt.Outcome != runtime.OutcomeRejected || receipt.Code != string(errcode.RUN002) ||
			!strings.Contains(err.Error(), "ingress_controller") {
			t.Fatalf("the Ingress connector applied stage %v: %+v %v", spec.Stage, receipt, err)
		}
	}
	if posts, patches := server.counts(); posts != 0 || patches != 0 || server.deletes != 0 {
		t.Fatalf("the Ingress connector wrote: %d POST, %d PATCH, %d DELETE", posts, patches, server.deletes)
	}
}
