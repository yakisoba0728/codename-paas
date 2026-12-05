//go:build integration

package kubernetes_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	apps "k8s.io/api/apps/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	client "k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/util/retry"
	gateway "sigs.k8s.io/gateway-api/apis/v1"
	gatewayclient "sigs.k8s.io/gateway-api/pkg/client/clientset/versioned"
	gatewaytyped "sigs.k8s.io/gateway-api/pkg/client/clientset/versioned/typed/apis/v1"

	adapter "github.com/codename-dev/codename/internal/adapters/kubernetes"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	planner "github.com/codename-dev/codename/internal/runtimeplan/kubernetes"
)

func testOperatorGateway(t *testing.T, adminREST, restricted *rest.Config, admin client.Interface, config adapter.Config, executor *adapter.Executor, placement runtime.ResolvedPlacement) {
	t.Helper()
	operator, err := admin.CoreV1().Namespaces().Get(t.Context(), config.GatewayNamespace, meta.GetOptions{})
	check(t, err)
	if operator.Name != config.Namespace+"-edge" || operator.Labels["codename.example/test-run"] != config.Namespace {
		t.Fatal("expected a distinct, owned operator namespace")
	}
	adminGateway, err := gatewayclient.NewForConfig(adminREST)
	check(t, err)
	limited, err := gatewayclient.NewForConfig(restricted)
	check(t, err)
	limitedCore, err := client.NewForConfig(restricted)
	check(t, err)

	route, err := limited.GatewayV1().HTTPRoutes(config.Namespace).Get(t.Context(), objectName(routeResource(placement)), meta.GetOptions{})
	check(t, err)
	parents := route.Spec.ParentRefs
	if len(parents) != 1 || parents[0].Name != gateway.ObjectName(config.GatewayName) ||
		parents[0].Namespace == nil || *parents[0].Namespace != gateway.Namespace(operator.Name) {
		t.Fatalf("unexpected parent refs: %+v", parents)
	}
	if route.Spec.Rules[0].BackendRefs[0].Namespace != nil {
		t.Fatal("backend Service was not namespace-local")
	}

	if !t.Run("QA13-002/MultiListener", func(t *testing.T) {
		testSingleListener(t, adminGateway, restricted, config, executor, placement)
	}) {
		return
	}
	gateways := adminGateway.GatewayV1().Gateways(operator.Name)
	bound, err := gateways.Get(t.Context(), config.GatewayName, meta.GetOptions{})
	check(t, err)
	registerGatewayRestore(t, gateways, executor, config.Target, bound)
	if !t.Run("RBAC", func(t *testing.T) {
		other := &gateway.Gateway{ObjectMeta: meta.ObjectMeta{Name: "r3b-other"}, Spec: *bound.Spec.DeepCopy()}
		other.Spec.GatewayClassName = "r3b-unmanaged"
		other.Spec.Listeners = []gateway.Listener{{Name: "http", Port: 8000, Protocol: gateway.HTTPProtocolType, Hostname: new(gateway.Hostname("other.r3b.test"))}}
		_, err := gateways.Create(t.Context(), other, meta.CreateOptions{})
		check(t, err)
		assertGatewayRBAC(t, limited, limitedCore, config)
	}) {
		return
	}

	placement.Resource.ID = work.ID{42}
	settings := *placement.Kubernetes
	settings.NodeRequirements = nil
	placement.Kubernetes = &settings
	t.Run("OutsideDelegatedHost", func(t *testing.T) {
		// T-KR7(b): a signed route outside the verified listener host is
		// refused by the connector before any HTTPRoute write.
		route := gatewayRouteAction(t, executor, placement, "outside.r3b.test")
		receipt, err := executor.Apply(t.Context(), envelope(t, config.Target, route))
		if !errors.Is(err, errcode.RUN002) || !errors.Is(err, runtime.ErrObservationOnly) || receipt.Outcome != runtime.OutcomeRejected {
			t.Fatalf("route outside the listener host: %+v %v", receipt, err)
		}
		if _, err := adminGateway.GatewayV1().HTTPRoutes(config.Namespace).Get(t.Context(), objectName(route.Spec().Ref), meta.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("route outside the listener host was written: %v", err)
		}
	})

	listenerIndex := func(listeners []gateway.Listener) int {
		return slices.IndexFunc(listeners, func(listener gateway.Listener) bool {
			return string(listener.Name) == config.Listener
		})
	}
	index := listenerIndex(bound.Spec.Listeners)
	if index < 0 {
		t.Fatal("fixture listener missing")
	}
	original := bound.Spec.Listeners[index].AllowedRoutes.DeepCopy()
	setAllowedRoutes := func(ctx context.Context, routes *gateway.AllowedRoutes) error {
		return retry.RetryOnConflict(retry.DefaultRetry, func() error {
			gw, err := gateways.Get(ctx, config.GatewayName, meta.GetOptions{})
			if err != nil {
				return err
			}
			index := listenerIndex(gw.Spec.Listeners)
			if index < 0 {
				return errors.New("fixture listener missing")
			}
			gw.Spec.Listeners[index].AllowedRoutes = routes
			_, err = gateways.Update(ctx, gw, meta.UpdateOptions{})
			return err
		})
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(t.Context()), 30*time.Second)
		defer cancel()
		check(t, setAllowedRoutes(ctx, original))
		check(t, wait.PollUntilContextCancel(ctx, 200*time.Millisecond, true, func(ctx context.Context) (bool, error) {
			capability, err := executor.Capabilities(ctx, config.Target)
			return len(capability.Diagnostics) == 0, err
		}))
	})

	for _, tt := range []struct {
		name   string
		policy gateway.RouteNamespaces
	}{
		{"Same", gateway.RouteNamespaces{From: new(gateway.NamespacesFromSame)}},
		{"SelectorMismatch", gateway.RouteNamespaces{
			From:     new(gateway.NamespacesFromSelector),
			Selector: &meta.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": operator.Name}},
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			routes := original.DeepCopy()
			if routes == nil {
				routes = &gateway.AllowedRoutes{}
			}
			routes.Namespaces = &tt.policy
			check(t, setAllowedRoutes(t.Context(), routes))
			check(t, wait.PollUntilContextTimeout(t.Context(), 200*time.Millisecond, 30*time.Second, true, func(ctx context.Context) (bool, error) {
				capability, err := executor.Capabilities(ctx, config.Target)
				return hasDiagnostic(capability, "gateway_allowed_routes"), err
			}))
			assertGatewayRejection(t, admin, adminGateway, config, executor, placement, "gateway_allowed_routes")
		})
	}
}

func registerGatewayRestore(t *testing.T, gateways gatewaytyped.GatewayInterface, executor *adapter.Executor, target runtime.TargetRef, saved *gateway.Gateway) {
	t.Helper()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(t.Context()), 30*time.Second)
		defer cancel()
		check(t, retry.RetryOnConflict(retry.DefaultRetry, func() error {
			current, err := gateways.Get(ctx, saved.Name, meta.GetOptions{})
			if err != nil {
				return err
			}
			current.Spec = *saved.Spec.DeepCopy()
			_, err = gateways.Update(ctx, current, meta.UpdateOptions{})
			return err
		}))
		check(t, wait.PollUntilContextTimeout(ctx, 200*time.Millisecond, 25*time.Second, true, func(ctx context.Context) (bool, error) {
			capability, err := executor.Capabilities(ctx, target)
			return len(capability.Diagnostics) == 0, err
		}))
	})
}

func assertGatewayRBAC(t *testing.T, limited gatewayclient.Interface, core client.Interface, config adapter.Config) {
	t.Helper()
	ctx := t.Context()
	gateways := limited.GatewayV1().Gateways(config.GatewayNamespace)
	_, err := gateways.Get(ctx, config.GatewayName, meta.GetOptions{})
	check(t, err)
	watch, err := gateways.Watch(ctx, meta.ListOptions{FieldSelector: fields.OneTermEqualSelector("metadata.name", config.GatewayName).String()})
	check(t, err)
	watch.Stop()

	_, err = gateways.Get(ctx, "r3b-other", meta.GetOptions{})
	requireForbidden(t, err, "unregistered Gateway get")
	_, err = gateways.Watch(ctx, meta.ListOptions{FieldSelector: "metadata.name=r3b-other"})
	requireForbidden(t, err, "unregistered Gateway watch")
	_, err = gateways.Watch(ctx, meta.ListOptions{})
	requireForbidden(t, err, "unfiltered Gateway watch")
	_, err = gateways.List(ctx, meta.ListOptions{})
	requireForbidden(t, err, "Gateway list")
	_, err = limited.GatewayV1().Gateways(config.Namespace).Get(ctx, config.GatewayName, meta.GetOptions{})
	requireForbidden(t, err, "environment namespace Gateway get")

	dryRun := []string{meta.DryRunAll}
	_, err = gateways.Patch(ctx, config.GatewayName, types.MergePatchType, []byte("{}"), meta.PatchOptions{DryRun: dryRun})
	requireForbidden(t, err, "operator Gateway patch")
	_, err = limited.GatewayV1().ReferenceGrants(config.GatewayNamespace).Create(ctx, &gateway.ReferenceGrant{
		ObjectMeta: meta.ObjectMeta{Name: "r3b-denied"},
	}, meta.CreateOptions{DryRun: dryRun})
	requireForbidden(t, err, "operator ReferenceGrant creation")
	_, err = core.AppsV1().Deployments(config.GatewayNamespace).Create(ctx, &apps.Deployment{
		ObjectMeta: meta.ObjectMeta{Name: "r3b-denied"},
	}, meta.CreateOptions{DryRun: dryRun})
	requireForbidden(t, err, "operator Deployment creation")
	_, err = core.CoreV1().Secrets(config.GatewayNamespace).Get(ctx, config.TLSSecret, meta.GetOptions{})
	requireForbidden(t, err, "operator TLS Secret read")
}

func hasDiagnostic(capability runtime.CapabilitySet, field string) bool {
	return slices.ContainsFunc(capability.Diagnostics, func(d runtime.Diagnostic) bool { return d.Field == field })
}

func assertGatewayRejection(t *testing.T, admin client.Interface, gatewayAPI gatewayclient.Interface, config adapter.Config, executor *adapter.Executor, placement runtime.ResolvedPlacement, field string) {
	t.Helper()
	observation, err := executor.Observe(t.Context(), config.Target, placement.Resource)
	check(t, err)
	capability := observation.Kubernetes.Capabilities
	plan, err := (planner.Planner{}).Plan(placement, observation)
	diagnostics := (planner.Planner{}).Validate(placement, capability)
	if observation.Ready || !errors.Is(err, errcode.RUN002) || len(plan.Actions) != 0 ||
		len(diagnostics) != 1 || diagnostics[0].Field != field {
		t.Fatalf("expected observation-only plan with %s: %+v, %v, %+v", field, plan, err, capability)
	}
	permissive := observationWithCapability(config.Target, config.Profile)
	plan, err = (planner.Planner{}).Plan(placement, permissive)
	check(t, err)
	for _, action := range plan.Actions {
		if field == "gateway_hostname" && action.Kind() == work.ActionEnsureRevision {
			continue
		}
		receipt, err := executor.Apply(t.Context(), envelope(t, config.Target, action))
		if !errors.Is(err, errcode.RUN002) || receipt.Outcome != runtime.OutcomeRejected || receipt.Code != string(errcode.RUN002) {
			t.Fatalf("expected rejection for %s: %+v %v", field, receipt, err)
		}
	}
	route := gatewayRouteAction(t, executor, placement, hostname)
	receipt, err := executor.Apply(t.Context(), envelope(t, config.Target, route))
	if !errors.Is(err, errcode.RUN002) || receipt.Outcome != runtime.OutcomeRejected {
		t.Fatalf("expected route rejection for %s: %+v %v", field, receipt, err)
	}
	assertMissingDeployment(t, admin, config.Namespace, placement.Resource)
	name := objectName(placement.Resource)
	if _, err := admin.CoreV1().Services(config.Namespace).Get(t.Context(), name, meta.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected no Service effects: %v", err)
	}
	if _, err := gatewayAPI.GatewayV1().HTTPRoutes(config.Namespace).Get(t.Context(), objectName(route.Spec().Ref), meta.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected no HTTPRoute effects: %v", err)
	}
}
