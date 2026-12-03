//go:build integration

package kubernetes_test

import (
	"context"
	"errors"
	"net/http"
	"os"
	"testing"
	"time"

	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/util/retry"
	gateway "sigs.k8s.io/gateway-api/apis/v1"
	gatewayclient "sigs.k8s.io/gateway-api/pkg/client/clientset/versioned"
	gatewaytyped "sigs.k8s.io/gateway-api/pkg/client/clientset/versioned/typed/apis/v1"

	adapter "github.com/codename-dev/codename/internal/adapters/kubernetes"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

func testSingleListener(t *testing.T, admin gatewayclient.Interface, restricted *rest.Config, config adapter.Config, executor *adapter.Executor, placement runtime.ResolvedPlacement) {
	t.Helper()
	// The preceding rollout can change the revision serving the stable Service.
	observed, err := executor.Observe(t.Context(), config.Target, placement.Resource)
	check(t, err)
	if !observed.Ready || observed.RevisionID == (runtime.ID{}) {
		t.Fatalf("approved route is not serving a revision: %+v", observed)
	}
	placement.Resource, placement.RevisionID = observed.Resource, observed.RevisionID
	routes := admin.GatewayV1().HTTPRoutes(config.Namespace)
	name := objectName(placement.Resource)
	approved := gateway.SectionName(config.GatewayListener)
	check(t, awaitListenerBinding(t.Context(), routes, name, approved))
	verifyListenerTraffic(t, config, placement, false)

	t.Run("PlanMismatch", func(t *testing.T) {
		mismatch := config
		mismatch.Listener = "webalternate"
		executor, err := adapter.New(restricted, mismatch)
		check(t, err)
		capability, err := executor.VerifyCluster(t.Context(), config.Target)
		if !errors.Is(err, errcode.RUN002) || !hasDiagnostic(capability, "gateway_listener_plan") {
			t.Fatalf("different listener from approved plan: %+v %v", capability, err)
		}
		observation, err := executor.Observe(t.Context(), config.Target, placement.Resource)
		check(t, err)
		if observation.Ready {
			t.Fatal("listener mismatch reported ready")
		}
	})

	t.Run("OmitSectionMutation", func(t *testing.T) {
		defer func() {
			ctx, cancel := context.WithTimeout(context.WithoutCancel(t.Context()), 35*time.Second)
			defer cancel()
			check(t, updateParentSection(ctx, routes, name, &approved))
			check(t, awaitListenerBinding(ctx, routes, name, approved))
		}()
		check(t, updateParentSection(t.Context(), routes, name, nil))
		verifyListenerTraffic(t, config, placement, true)
		t.Log("sectionName 제거 시 HTTP 및 추가 HTTPS listener에서 앱에 도달")
	})
	verifyListenerTraffic(t, config, placement, false)
}

func awaitListenerBinding(ctx context.Context, routes gatewaytyped.HTTPRouteInterface, name string, approved gateway.SectionName) error {
	return wait.PollUntilContextTimeout(ctx, 200*time.Millisecond, 30*time.Second, true, func(ctx context.Context) (bool, error) {
		route, err := routes.Get(ctx, name, meta.GetOptions{})
		if err != nil {
			return false, err
		}
		spec, status := route.Spec.ParentRefs, route.Status.Parents
		if len(spec) != 1 || spec[0].SectionName == nil || *spec[0].SectionName != approved ||
			len(status) != 1 || status[0].ParentRef.SectionName == nil || *status[0].ParentRef.SectionName != approved {
			return false, nil
		}
		for _, condition := range status[0].Conditions {
			if condition.Type == "Accepted" && condition.Status == meta.ConditionTrue && condition.ObservedGeneration == route.Generation {
				return true, nil
			}
		}
		return false, nil
	})
}

func updateParentSection(ctx context.Context, routes gatewaytyped.HTTPRouteInterface, name string, section *gateway.SectionName) error {
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		route, err := routes.Get(ctx, name, meta.GetOptions{})
		if err != nil {
			return err
		}
		route.Spec.ParentRefs[0].SectionName = section
		_, err = routes.Update(ctx, route, meta.UpdateOptions{})
		return err
	})
}

func verifyListenerTraffic(t *testing.T, config adapter.Config, placement runtime.ResolvedPlacement, leaked bool) {
	t.Helper()
	verified := config.Probe.(httpsProbe)
	expected := runtime.ExpectedService{Resource: placement.Resource, Revision: placement.RevisionID, Path: "/"}
	alternate := verified
	alternatePort := os.Getenv("R3B_ALTERNATE_PORT")
	httpPort := os.Getenv("R3B_HTTP_PORT")
	if alternatePort == "" || httpPort == "" {
		t.Fatal("multi-listener fixture has missing port forwards")
	}
	alternate.endpoint = "https://127.0.0.1:" + alternatePort + "/"
	cleartext := verified
	cleartext.endpoint = "http://127.0.0.1:" + httpPort + "/"
	check(t, wait.PollUntilContextTimeout(t.Context(), 200*time.Millisecond, 30*time.Second, true, func(ctx context.Context) (bool, error) {
		secureCode, secureErr := probeListener(ctx, verified)
		alternateCode, alternateErr := probeListener(ctx, alternate)
		httpCode, httpErr := probeListener(ctx, cleartext)
		if secureErr != nil || secureCode != http.StatusOK || httpErr != nil {
			return false, nil
		}
		if leaked {
			return httpCode == http.StatusOK && alternateErr == nil && alternateCode == http.StatusOK, nil
		}
		return httpCode == http.StatusNotFound && (alternateErr != nil || alternateCode == http.StatusNotFound), nil
	}))
	public, err := verified.ProbePublic(t.Context(), hostname, expected)
	check(t, err)
	if public.StatusCode != http.StatusOK || !public.TLSValid || public.Revision != placement.RevisionID {
		t.Fatalf("verified listener has no application revision: %+v", public)
	}
}

func probeListener(ctx context.Context, p httpsProbe) (int, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, p.endpoint, nil)
	if err != nil {
		return 0, err
	}
	request.Host = hostname
	response, err := p.client.Do(request)
	if err != nil {
		return 0, err
	}
	return response.StatusCode, response.Body.Close()
}
