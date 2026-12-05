package kubernetes

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	admission "k8s.io/api/admissionregistration/v1"
	apps "k8s.io/api/apps/v1"
	authorization "k8s.io/api/authorization/v1"
	core "k8s.io/api/core/v1"
	discovery "k8s.io/api/discovery/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/rest"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

const (
	nsPath           = "/api/v1/namespaces/fixture"
	appPath          = "/apis/apps/v1/namespaces/fixture/deployments"
	svcPath          = nsPath + "/services"
	routePath        = gatewayAPI + "/v1/namespaces/fixture/httproutes"
	classPath        = gatewayAPI + "/v1/gatewayclasses/fixture"
	ingressClassPath = "/apis/networking.k8s.io/v1/ingressclasses/fixture"
	gwPath           = gatewayAPI + "/v1/namespaces/operator/gateways/fixture"
)

func TestConnectorRollout(t *testing.T) {
	for _, profile := range []string{runtime.ProfileGateway, runtime.ProfileIngress} {
		t.Run(profile, func(t *testing.T) {
			executor, server := fixtureExecutor(t, profile)
			ref := fixtureRef()
			revision := runtime.KubernetesRevisionSpec{
				Ref: ref, RevisionID: work.ID{9}, Repository: "registry.example/app",
				Digest: work.Digest{7}, Port: 8080, Replicas: 1,
			}
			route := gatewayRoute(ref.ID, "http")
			checkApply(t, executor, revisionAction(t, revision))
			checkApply(t, executor, revisionAction(t, revision))
			if posts, patches := server.counts(); posts != 2 || patches != 2 {
				t.Fatalf("expected race-safe create and repeated apply: %d POST, %d PATCH", posts, patches)
			}
			server.setStatus(t, appPath+"/"+revisionDeploymentName(ref.ID, revision.RevisionID), `{"observedGeneration":1,"replicas":1,"readyReplicas":1,"updatedReplicas":1,"availableReplicas":1}`)
			server.seedReadyEndpoint(t, executor, revision)
			if profile != runtime.ProfileGateway {
				// An ingress connector issues no route (D-029 supplement).
				receipt, err := executor.Apply(t.Context(), bound(t, executor, routeAction(t, route)))
				if !errors.Is(err, errcode.RUN001) || receipt.Outcome != runtime.OutcomeRejected {
					t.Fatalf("ingress connector applied a route: %+v %v", receipt, err)
				}
				// Without a route the stable Service is reported by
				// ObserveOwnedResource, never as publicly served.
				requireReadiness(t, executor, ref, false)
				return
			}
			checkApply(t, executor, routeAction(t, route))
			checkApply(t, executor, routeAction(t, route))
			if posts, patches := server.counts(); posts != 3 || patches != 4 {
				t.Fatalf("expected one race-safe route create and a repeated route apply: %d POST, %d PATCH", posts, patches)
			}
			exerciseRouteStatus(t, executor, server, routePath+"/"+executor.metadata(route.Ref).Name, ref)
			exercisePublicHealth(t, executor, ref)
		})
	}
}

func exercisePublicHealth(t *testing.T, executor *Executor, ref runtime.ResourceRef) {
	t.Helper()
	for _, code := range []int{http.StatusOK, http.StatusFound, http.StatusUnauthorized, http.StatusNotFound, http.StatusInternalServerError} {
		executor.config.Probe = probeResult{tls: true, code: code}
		observation, err := executor.Observe(t.Context(), executor.config.Target, ref)
		if err != nil || observation.Ready != (code < 500) || !observation.Kubernetes.WeakHealthCheck {
			t.Fatalf("weak health for status %d: %+v %v", code, observation, err)
		}
	}
	executor.config.Probe = probeResult{code: http.StatusOK}
	requireReadiness(t, executor, ref, false)
}

func exerciseRouteStatus(t *testing.T, executor *Executor, server *apiFixture, path string, ref runtime.ResourceRef) {
	t.Helper()
	const status = `{"parents":[{"parentRef":{"name":"fixture","namespace":"operator","sectionName":"https"},
		"controllerName":"example.test/controller","conditions":[
		{"type":"Accepted","status":"True","observedGeneration":1},
		{"type":"ResolvedRefs","status":"True","observedGeneration":1}]}]}`
	// The confirmed route is served; each stale or foreign status withdraws it.
	requireReadiness(t, executor, ref, true)
	for _, stage := range []struct{ old, value string }{
		{`"observedGeneration":1`, `"observedGeneration":2`},
		{`"sectionName":"https"`, `"sectionName":"other"`},
		{`"status":"True"`, `"status":"False"`},
	} {
		server.setStatus(t, path, strings.Replace(status, stage.old, stage.value, 1))
		requireReadiness(t, executor, ref, false)
	}
	server.setStatus(t, path, status)
}

func TestGuardedApply(t *testing.T) {
	for _, tt := range []struct {
		name   string
		change func(*Executor, *apiFixture, *runtime.KubernetesRevisionSpec)
		want   error
	}{
		{"expired evidence", func(e *Executor, _ *apiFixture, _ *runtime.KubernetesRevisionSpec) { e.config.Evidence = nil }, runtime.ErrObservationOnly},
		{"unrestricted namespace", func(_ *Executor, s *apiFixture, _ *runtime.KubernetesRevisionSpec) {
			s.put(nsPath, `{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"fixture","labels":{"test":"true"}}}`)
		}, runtime.ErrObservationOnly},
		{"unavailable Gateway API", func(_ *Executor, s *apiFixture, _ *runtime.KubernetesRevisionSpec) {
			s.put(gatewayAPI+"/v1", "")
		}, runtime.ErrObservationOnly},
		{"unprogrammed Gateway", func(_ *Executor, s *apiFixture, _ *runtime.KubernetesRevisionSpec) {
			s.put(gwPath, strings.Replace(gatewayJSON, `"Programmed","status":"True"`, `"Programmed","status":"False"`, 1))
		}, runtime.ErrObservationOnly},
		{"foreign service", func(e *Executor, s *apiFixture, r *runtime.KubernetesRevisionSpec) {
			s.put(svcPath+"/"+e.metadata(r.Ref).Name, `{"kind":"Service","apiVersion":"v1","metadata":{"resourceVersion":"25"}}`)
		}, ErrForeignResource},
	} {
		t.Run(tt.name, func(t *testing.T) {
			executor, server := fixtureExecutor(t, runtime.ProfileGateway)
			revision := runtime.KubernetesRevisionSpec{
				Ref: fixtureRef(), RevisionID: work.ID{9}, Repository: "registry.example/app",
				Digest: work.Digest{7}, Port: 8080, Replicas: 1,
			}
			tt.change(executor, server, &revision)
			receipt, err := executor.Apply(t.Context(), bound(t, executor, revisionAction(t, revision)))
			if !errors.Is(err, tt.want) || receipt.Outcome != runtime.OutcomeRejected {
				t.Fatalf("expected %v, got %+v %v", tt.want, receipt, err)
			}
			if posts, patches := server.counts(); posts != 0 || patches != 0 {
				t.Fatalf("rejected action attempted writes: POST=%d PATCH=%d", posts, patches)
			}
		})
	}
}

func TestRouteChecksBackendAndProfile(t *testing.T) {
	ingress, server := fixtureExecutor(t, runtime.ProfileIngress)
	route := gatewayRoute(fixtureRef().ID, "http")
	receipt, err := ingress.Apply(t.Context(), bound(t, ingress, routeAction(t, route)))
	if !errors.Is(err, runtime.ErrUnsupported) || !errors.Is(err, errcode.RUN001) || receipt.Outcome != runtime.OutcomeRejected {
		t.Fatalf("profile mismatch: %+v %v", receipt, err)
	}
	if posts, patches := server.counts(); posts != 0 || patches != 0 {
		t.Fatal("ingress connector attempted route writes")
	}
	executor, server := fixtureExecutor(t, runtime.ProfileGateway)
	_, err = executor.Apply(t.Context(), bound(t, executor, routeAction(t, route)))
	if !errors.Is(err, ErrBackend) {
		t.Fatalf("route without backend: %v", err)
	}
	if posts, patches := server.counts(); posts != 0 || patches != 0 {
		t.Fatal("invalid routes attempted writes")
	}
}

func TestWrongTarget(t *testing.T) {
	executor, _ := fixtureExecutor(t, runtime.ProfileGateway)
	if _, err := executor.Observe(t.Context(), runtime.TargetRef{}, fixtureRef()); !errors.Is(err, errcode.RES001) {
		t.Fatalf("observe: %v", err)
	}
	if _, err := executor.Capabilities(t.Context(), runtime.TargetRef{}); !errors.Is(err, errcode.RES001) {
		t.Fatalf("capabilities: %v", err)
	}
	if _, err := executor.Apply(t.Context(), runtime.VerifiedEnvelope{}); !errors.Is(err, errcode.AGENT003) {
		t.Fatalf("apply: %v", err)
	}
}

func checkApply(t *testing.T, executor *Executor, action work.TypedAction) {
	t.Helper()
	receipt, err := executor.Apply(t.Context(), bound(t, executor, action))
	if err != nil || receipt.Outcome != runtime.OutcomeObserved || receipt.Code != "" {
		t.Fatalf("apply %v: %+v %v", action.Kind(), receipt, err)
	}
}

func requireReadiness(t *testing.T, executor *Executor, ref runtime.ResourceRef, ready bool) {
	t.Helper()
	observation, err := executor.Observe(t.Context(), executor.config.Target, ref)
	if err != nil || observation.Ready != ready {
		t.Fatalf("observation: %+v %v, wanted Ready=%t", observation, err, ready)
	}
}

func fixtureRef() runtime.ResourceRef {
	return work.ResourceRef{ID: work.ID{8}, Generation: 1, Fence: 1}
}

func bound(t *testing.T, executor *Executor, action work.TypedAction) runtime.VerifiedEnvelope {
	t.Helper()
	key := work.WorkKey{
		InstallationID: executor.config.Installation, OrganizationID: work.ID{2},
		OperationID: work.ID{3}, TargetID: executor.config.Target.TargetID,
	}
	envelope, err := runtime.BindVerifiedEnvelope(key, executor.config.Target, action, work.Digest{1})
	if err != nil {
		t.Fatal(err)
	}
	return envelope
}

type probeResult struct {
	tls  bool
	code int
}

func (probeResult) ProbePrivate(context.Context, runtime.ApprovedEndpoint) (runtime.Connectivity, error) {
	return runtime.Connectivity{}, errors.New("unexpected private probe")
}

func (p probeResult) ProbePublic(_ context.Context, host runtime.ApprovedHostname, service runtime.ExpectedService) (runtime.PublicProbe, error) {
	return runtime.PublicProbe{
		Connectivity: runtime.Connectivity{Reachable: host == "app.test" && service.Path == "/" && service.Resource == fixtureRef() && service.Revision == (work.ID{9})},
		TLSValid:     p.tls, StatusCode: p.code, Revision: work.ID{9},
	}, nil
}

const gatewayJSON = `{"kind":"Gateway","apiVersion":"gateway.networking.k8s.io/v1",
	"metadata":{"name":"fixture","namespace":"fixture","generation":1},
	"spec":{"gatewayClassName":"fixture","listeners":[{"name":"https","protocol":"HTTPS","port":443,
	  "hostname":"*.test","tls":{"certificateRefs":[{"name":"fixture-tls","kind":"Secret","group":""}]},
	  "allowedRoutes":{"kinds":[{"kind":"HTTPRoute"}],"namespaces":{"from":"Selector","selector":{"matchLabels":{"test":"true"}}}}}]},
	"status":{"conditions":[{"type":"Programmed","status":"True","observedGeneration":1}],
	  "listeners":[{"name":"https","conditions":[{"type":"Accepted","status":"True","observedGeneration":1},
	  {"type":"Programmed","status":"True","observedGeneration":1},{"type":"ResolvedRefs","status":"True","observedGeneration":1}]}]}}`

func fixtureExecutor(t *testing.T, profile string) (*Executor, *apiFixture) {
	t.Helper()
	api := &apiFixture{objects: map[string]string{
		"/version": `{"gitVersion":"v1.37.2+k3s1"}`,
		"/api/v1/namespaces": `{"apiVersion":"v1","kind":"NamespaceList","metadata":{"resourceVersion":"10"},"items":[
			{"metadata":{"name":"fixture","uid":"fixture-uid"}},{"metadata":{"name":"operator","uid":"operator-uid"}}]}`,
		nsPath: `{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"fixture",
			"labels":{"pod-security.kubernetes.io/enforce":"restricted","test":"true"}}}`,
	}, rbac: chartRBAC(profile)}
	if profile == runtime.ProfileGateway {
		api.objects[gatewayAPI+"/v1"] = `{"apiVersion":"v1","kind":"APIResourceList",
			"groupVersion":"gateway.networking.k8s.io/v1","resources":[{"name":"gatewayclasses"},{"name":"gateways"},{"name":"httproutes"}]}`
		api.objects[classPath] = `{"apiVersion":"gateway.networking.k8s.io/v1","kind":"GatewayClass",
			"metadata":{"name":"fixture","generation":1},"spec":{"controllerName":"example.test/controller"},
			"status":{"conditions":[{"type":"Accepted","status":"True","observedGeneration":1}]}}`
		api.objects[gwPath] = gatewayJSON
	} else {
		api.objects["/apis/networking.k8s.io/v1"] = `{"apiVersion":"v1","kind":"APIResourceList",
			"groupVersion":"networking.k8s.io/v1","resources":[{"name":"ingresses"},{"name":"ingressclasses"}]}`
		api.objects[ingressClassPath] = `{"apiVersion":"networking.k8s.io/v1","kind":"IngressClass",
			"metadata":{"name":"fixture"},"spec":{"controller":"example.test/controller"}}`
	}
	api.seedAdmission()
	server := httptest.NewServer(api)
	t.Cleanup(server.Close)
	executor, err := New(&rest.Config{Host: server.URL, QPS: 1000, Burst: 1000, ContentConfig: rest.ContentConfig{ContentType: "application/json"}}, fixtureConfig(profile))
	if err != nil {
		t.Fatal(err)
	}
	return executor, api
}

func fixtureConfig(profile string) Config {
	return Config{
		Target:       work.TargetRef{TargetID: work.ID{1}, AgentID: work.ID{2}, Kind: work.RuntimeKubernetes},
		Installation: work.ID{3}, Namespace: "fixture", Profile: profile,
		EnableExperimentalIngress: profile == runtime.ProfileIngress,
		Class:                     "fixture", Controller: "example.test/controller", Gateway: "fixture", GatewayListener: "https", Listener: "https", TLSSecret: "fixture-tls",
		GatewayNamespace: "operator",
		Evidence: func(context.Context, runtime.TargetRef) Evidence {
			return Evidence{
				ExpiresAt: time.Now().Add(time.Hour), NetworkPolicyEnforced: true, SecretsEncrypted: true,
				RestrictedRBAC: true, CertificateReady: true, IngressControllerReady: true,
			}
		},
		Probe: probeResult{tls: true, code: http.StatusOK},
	}
}

type apiFixture struct {
	mu             sync.Mutex
	objects        map[string]string
	posts, patches int
	deletes        int
	// admitPatch changes a patch as a mutating admission would.
	admitPatch func(metadata map[string]any)
	// statusAfterCreate is how many route creations the fixture Gateway
	// controller answers with a status write before the next request, which
	// changes the stored resourceVersion.
	statusAfterCreate int
	permissions       bool
	allowDryRun       bool
	// rbac answers the connector's rules reviews, the chart's grants unless
	// a test changes them.
	rbac *rbacCluster
}

func (a *apiFixture) seedReadyEndpoint(t *testing.T, executor *Executor, revision runtime.KubernetesRevisionSpec) {
	t.Helper()
	stamp := executor.metadata(revision.Ref)
	deployment := executor.deployment(stamp, revision)
	const replicaSet = "fixture-owned-set"
	pod := core.Pod{
		ObjectMeta: meta.ObjectMeta{Name: deployment.Name + "-pod", Namespace: stamp.Namespace,
			UID: "fixture-pod", Labels: deployment.Spec.Template.Labels,
			OwnerReferences: []meta.OwnerReference{fixtureOwner("apps/v1", "ReplicaSet", replicaSet, replicaSet)}},
		Spec: deployment.Spec.Template.Spec,
		Status: core.PodStatus{PodIPs: []core.PodIP{{IP: "10.1.0.1"}},
			Conditions: []core.PodCondition{{Type: core.PodReady, Status: core.ConditionTrue}}},
	}
	a.putObject(t, nsPath+"/pods", &core.PodList{
		TypeMeta: meta.TypeMeta{APIVersion: "v1", Kind: "PodList"}, Items: []core.Pod{pod},
	})
	a.putObject(t, "/apis/apps/v1/namespaces/"+stamp.Namespace+"/replicasets", &apps.ReplicaSetList{
		TypeMeta: meta.TypeMeta{APIVersion: "apps/v1", Kind: "ReplicaSetList"},
		Items: []apps.ReplicaSet{{ObjectMeta: meta.ObjectMeta{Name: replicaSet, UID: replicaSet, Namespace: stamp.Namespace,
			OwnerReferences: []meta.OwnerReference{fixtureOwner("apps/v1", "Deployment", deployment.Name, deployment.Name)}}}},
	})
	ports := []discovery.EndpointPort{{Name: new("http"), Port: new(int32(revision.Port))}}
	if len(revision.Ports) != 0 {
		ports = nil
		for _, port := range revision.Ports {
			ports = append(ports, discovery.EndpointPort{Name: new(port.Name), Port: new(int32(port.Port))})
		}
	}
	a.putObject(t, "/apis/discovery.k8s.io/v1/namespaces/"+stamp.Namespace+"/endpointslices", &discovery.EndpointSliceList{
		TypeMeta: meta.TypeMeta{APIVersion: discovery.SchemeGroupVersion.String(), Kind: "EndpointSliceList"},
		Items: []discovery.EndpointSlice{{
			ObjectMeta: meta.ObjectMeta{Labels: map[string]string{discovery.LabelManagedBy: endpointsController, discovery.LabelServiceName: stamp.Name},
				OwnerReferences: []meta.OwnerReference{fixtureOwner("v1", "Service", stamp.Name, stamp.Name)}},
			Ports: ports,
			Endpoints: []discovery.Endpoint{{Conditions: discovery.EndpointConditions{Ready: new(true)},
				Addresses: []string{pod.Status.PodIPs[0].IP},
				TargetRef: &core.ObjectReference{Kind: "Pod", Namespace: pod.Namespace, Name: pod.Name, UID: pod.UID}}},
		}},
	})
}

func fixtureOwner(version, kind, name, uid string) meta.OwnerReference {
	return meta.OwnerReference{APIVersion: version, Kind: kind, Name: name, UID: types.UID(uid), Controller: new(true)}
}

func (a *apiFixture) putObject(t *testing.T, path string, object any) {
	t.Helper()
	body, err := json.Marshal(object)
	if err != nil {
		t.Fatal(err)
	}
	a.put(path, string(body))
}

func (a *apiFixture) counts() (int, int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.posts, a.patches
}

func (a *apiFixture) put(path, body string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.objects[path] = body
}

func (a *apiFixture) setStatus(t *testing.T, path, status string) {
	t.Helper()
	a.mu.Lock()
	defer a.mu.Unlock()
	var resource map[string]json.RawMessage
	if err := json.Unmarshal([]byte(a.objects[path]), &resource); err != nil {
		t.Fatal(err)
	}
	resource["status"] = json.RawMessage(status)
	bytes, err := json.Marshal(resource)
	if err != nil {
		t.Fatal(err)
	}
	a.objects[path] = string(bytes)
}

func (a *apiFixture) ServeHTTP(response http.ResponseWriter, request *http.Request) {
	if request.URL.Path == "/api/v1/namespaces" && request.URL.Query().Get("watch") == "true" {
		response.Header().Set("Content-Type", "application/json")
		response.WriteHeader(http.StatusOK)
		if http.NewResponseController(response).Flush() == nil {
			<-request.Context().Done()
		}
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	response.Header().Set("Content-Type", "application/json")
	switch request.Method {
	case http.MethodGet:
		a.serveGet(response, request)
	case http.MethodPost, http.MethodPatch:
		if a.admissionRequest(response, request) {
			return
		}
		a.writeResource(response, request)
	case http.MethodDelete:
		a.serveDelete(response, request)
	default:
		response.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (a *apiFixture) serveGet(response http.ResponseWriter, request *http.Request) {
	switch request.URL.Path {
	case appPath:
		_ = json.NewEncoder(response).Encode(map[string]any{"apiVersion": "apps/v1", "kind": "DeploymentList",
			"items": a.selected(appPath, request.URL.Query().Get("labelSelector"))})
	case routePath:
		_ = json.NewEncoder(response).Encode(map[string]any{"apiVersion": "gateway.networking.k8s.io/v1", "kind": "HTTPRouteList",
			"metadata": map[string]string{}, "items": a.selected(routePath, request.URL.Query().Get("labelSelector"))})
	default:
		if body := a.objects[request.URL.Path]; body != "" {
			_, _ = io.WriteString(response, body)
		} else {
			http.NotFound(response, request)
		}
	}
}

func (a *apiFixture) serveDelete(response http.ResponseWriter, request *http.Request) {
	if a.objects[request.URL.Path] == "" {
		http.NotFound(response, request)
		return
	}
	var options meta.DeleteOptions
	if json.NewDecoder(request.Body).Decode(&options) == nil && options.Preconditions != nil {
		stored := a.storedMetadata(request.URL.Path)
		if uid := options.Preconditions.UID; uid != nil && string(*uid) != stored.UID ||
			options.Preconditions.ResourceVersion != nil && *options.Preconditions.ResourceVersion != stored.Version {
			response.WriteHeader(http.StatusConflict)
			return
		}
	}
	delete(a.objects, request.URL.Path)
	a.deletes++
	_, _ = io.WriteString(response, `{"kind":"Status","apiVersion":"v1","status":"Success"}`)
}

const (
	admissionAPIPath = admissionAPI
	authAPIPath      = "/apis/authorization.k8s.io/v1"
	selfReviewPath   = "/apis/authentication.k8s.io/v1/selfsubjectreviews"
	workloadPolicy   = "fixture-connector-workload"
	servicePolicy    = "fixture-connector-service"
)

func (a *apiFixture) seedAdmission() {
	a.objects[admissionAPIPath] = `{"apiVersion":"v1","kind":"APIResourceList","groupVersion":"admissionregistration.k8s.io/v1","resources":[{"name":"validatingadmissionpolicies"},{"name":"validatingadmissionpolicybindings"}]}`
	for _, item := range []struct{ name, group, resource string }{
		{workloadPolicy, "apps", "deployments"}, {servicePolicy, "", "services"},
	} {
		policy := admission.ValidatingAdmissionPolicy{
			TypeMeta: meta.TypeMeta{APIVersion: admissionGroup + "/v1", Kind: "ValidatingAdmissionPolicy"},
			Spec: admission.ValidatingAdmissionPolicySpec{
				FailurePolicy: new(admission.Fail),
				MatchConstraints: &admission.MatchResources{ResourceRules: []admission.NamedRuleWithOperations{{
					RuleWithOperations: admission.RuleWithOperations{
						Operations: []admission.OperationType{admission.Create, admission.Update},
						Rule:       admission.Rule{APIGroups: []string{item.group}, APIVersions: []string{"v1"}, Resources: []string{item.resource}},
					},
				}}},
				MatchConditions: []admission.MatchCondition{{Name: "connector", Expression: `request.userInfo.username == "system:serviceaccount:fixture:connector"`}},
				Validations:     []admission.Validation{{Expression: "true"}},
			},
		}
		binding := admission.ValidatingAdmissionPolicyBinding{
			TypeMeta: meta.TypeMeta{APIVersion: admissionGroup + "/v1", Kind: "ValidatingAdmissionPolicyBinding"},
			Spec: admission.ValidatingAdmissionPolicyBindingSpec{
				PolicyName: item.name, ValidationActions: []admission.ValidationAction{admission.Deny},
				MatchResources: &admission.MatchResources{NamespaceSelector: &meta.LabelSelector{MatchLabels: map[string]string{namespaceLabel: "fixture"}}},
			},
		}
		body, _ := json.Marshal(policy)
		a.objects[admissionAPIPath+"/validatingadmissionpolicies/"+item.name] = string(body)
		body, _ = json.Marshal(binding)
		a.objects[admissionAPIPath+"/validatingadmissionpolicybindings/"+item.name] = string(body)
	}
}

func (a *apiFixture) admissionRequest(response http.ResponseWriter, request *http.Request) bool {
	switch request.URL.Path {
	case selfReviewPath:
		_, _ = io.WriteString(response, `{"status":{"userInfo":{"username":"system:serviceaccount:fixture:connector"}}}`)
		return true
	case authAPIPath + "/selfsubjectrulesreviews":
		var review authorization.SelfSubjectRulesReview
		_ = json.NewDecoder(request.Body).Decode(&review)
		review.Status = authorization.SubjectRulesReviewStatus{
			ResourceRules: a.rbac.rules[review.Spec.Namespace], NonResourceRules: a.rbac.nonResource,
		}
		_ = json.NewEncoder(response).Encode(review)
		return true
	case authAPIPath + "/selfsubjectaccessreviews":
		_ = json.NewEncoder(response).Encode(map[string]any{"status": map[string]bool{"allowed": a.permissions}})
		return true
	}
	if request.URL.Query().Get("dryRun") != meta.DryRunAll {
		return false
	}
	body, _ := io.ReadAll(request.Body)
	var name string
	switch request.URL.Path {
	case appPath:
		var object apps.Deployment
		if json.Unmarshal(body, &object) == nil && object.Spec.Template.Spec.ServiceAccountName == "codename-admission-fixture" {
			name = workloadPolicy
		}
	case svcPath:
		var object core.Service
		if json.Unmarshal(body, &object) == nil && len(object.Spec.ExternalIPs) > 0 {
			name = servicePolicy
		}
	}
	if name != "" && !a.allowDryRun {
		response.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(response).Encode(meta.Status{
			TypeMeta: meta.TypeMeta{Kind: "Status", APIVersion: "v1"},
			Status:   meta.StatusFailure, Code: http.StatusForbidden, Reason: meta.StatusReasonForbidden,
			Message: "ValidatingAdmissionPolicy '" + name + "' with binding '" + name + "' denied request: fixture",
		})
	} else {
		_, _ = response.Write(body)
	}
	return true
}

type fakeMetadata struct {
	Name       string `json:"name"`
	UID        string `json:"uid"`
	Version    string `json:"resourceVersion"`
	Generation int    `json:"generation"`
}

// storedMetadata reads the metadata of the object stored at path.
func (a *apiFixture) storedMetadata(path string) fakeMetadata {
	var object struct {
		Metadata fakeMetadata `json:"metadata"`
	}
	_ = json.Unmarshal([]byte(a.objects[path]), &object)
	return object.Metadata
}

func (a *apiFixture) writeResource(response http.ResponseWriter, request *http.Request) {
	var body map[string]json.RawMessage
	var metadata fakeMetadata
	if json.NewDecoder(request.Body).Decode(&body) != nil || json.Unmarshal(body["metadata"], &metadata) != nil ||
		!expectedManager(request) {
		response.WriteHeader(http.StatusBadRequest)
		return
	}
	path := request.URL.Path
	switch request.Method {
	case http.MethodPost:
		path += "/" + metadata.Name
		if a.objects[path] != "" {
			response.WriteHeader(http.StatusConflict)
			return
		}
		a.posts++
	case http.MethodPatch:
		if !validPatch(request, body, metadata, a.objects[path]) || metadata.Version != a.storedMetadata(path).Version {
			response.WriteHeader(http.StatusConflict)
			return
		}
		a.patches++
	}
	metadata.Generation = 1
	metadata.Version = "42"
	var fields map[string]any
	err := json.Unmarshal(body["metadata"], &fields)
	if err != nil {
		response.WriteHeader(http.StatusBadRequest)
		return
	}
	if request.Method == http.MethodPatch && a.admitPatch != nil {
		a.admitPatch(fields)
	}
	fields["generation"], fields["resourceVersion"], fields["uid"] = metadata.Generation, metadata.Version, metadata.Name
	body["metadata"], _ = json.Marshal(fields)
	if strings.HasPrefix(path, routePath+"/") {
		// The fixture controller accepts every written route on the listener.
		body["status"] = json.RawMessage(acceptedRouteStatus)
	}
	serialized, _ := json.Marshal(body)
	a.objects[path] = string(serialized)
	if request.Method == http.MethodPost && strings.HasPrefix(path, routePath+"/") && a.statusAfterCreate > 0 {
		a.statusAfterCreate--
		fields["resourceVersion"] = "77"
		stored := maps.Clone(body)
		stored["metadata"], _ = json.Marshal(fields)
		controlled, _ := json.Marshal(stored)
		a.objects[path] = string(controlled)
	}
	_, _ = response.Write(serialized)
}

func validPatch(request *http.Request, body map[string]json.RawMessage, metadata fakeMetadata, current string) bool {
	return current != "" && len(body["status"]) == 0 &&
		request.Header.Get("Content-Type") == "application/apply-patch+yaml" &&
		request.URL.Query().Get("force") == ""
}

func expectedManager(request *http.Request) bool {
	want := manager
	if request.Method == http.MethodPost && request.URL.Path != svcPath {
		want = bootstrapManager
	}
	return request.URL.Query().Get("fieldManager") == want
}

func TestRetriesResourceVersionConflict(t *testing.T) {
	conflict := apierrors.NewConflict(schema.GroupResource{Group: "apps", Resource: "deployments"}, "fixture", errors.New("changed resourceVersion"))
	attempts := 0
	retried, err := retryConflict(t.Context(), func(context.Context) error {
		attempts++
		if attempts == 1 {
			return conflict
		}
		return ErrForeignResource
	})
	if !retried || !errors.Is(err, ErrForeignResource) || attempts != 2 {
		t.Fatalf("retry did not stop after the ownership check: attempts=%d error=%v", attempts, err)
	}
}

func revisionAction(t *testing.T, spec runtime.KubernetesRevisionSpec) runtime.KubernetesRevision {
	t.Helper()
	action, err := runtime.NewKubernetesRevision(spec)
	if err != nil {
		t.Fatal(err)
	}
	return action
}

func routeAction(t *testing.T, spec runtime.KubernetesRouteSpec) runtime.KubernetesRoute {
	t.Helper()
	action, err := runtime.NewKubernetesRoute(spec)
	if err != nil {
		t.Fatal(err)
	}
	return action
}

const acceptedRouteStatus = `{"parents":[{"parentRef":{"name":"fixture","namespace":"operator","sectionName":"https"},
	"controllerName":"example.test/controller","conditions":[
	{"type":"Accepted","status":"True","observedGeneration":1},
	{"type":"ResolvedRefs","status":"True","observedGeneration":1}]}]}`

// selected lists the stored objects under prefix whose labels match an
// equality selector, as the API server's label filter does.
func (a *apiFixture) selected(prefix, selector string) []json.RawMessage {
	want := map[string]string{}
	for _, term := range strings.Split(selector, ",") {
		if key, value, ok := strings.Cut(term, "="); ok {
			want[key] = value
		}
	}
	var items []json.RawMessage
	for path, body := range a.objects {
		if body == "" || !strings.HasPrefix(path, prefix+"/") {
			continue
		}
		var object struct {
			Metadata struct {
				Labels map[string]string `json:"labels"`
			} `json:"metadata"`
		}
		if json.Unmarshal([]byte(body), &object) != nil {
			continue
		}
		matched := true
		for key, value := range want {
			matched = matched && object.Metadata.Labels[key] == value
		}
		if matched {
			items = append(items, json.RawMessage(body))
		}
	}
	return items
}

// gatewayRoute is a K Gateway route of the fixture route resource to the
// placement's stable Service, on the fixture connector's binding.
func gatewayRoute(placement runtime.ID, port string) runtime.KubernetesRouteSpec {
	return runtime.KubernetesRouteSpec{
		Ref: work.ResourceRef{ID: work.ID{0x52}, Generation: 1, Fence: 1}, Placement: placement, PortName: port,
		Hostname: "app.test", Namespace: "fixture",
		Parent: runtime.KubernetesGatewayParent{Name: "fixture", Namespace: "operator", Listener: "https"},
	}
}
