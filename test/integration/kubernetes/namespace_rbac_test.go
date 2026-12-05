//go:build integration

package kubernetes_test

import (
	"context"
	"errors"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	authorization "k8s.io/api/authorization/v1"
	core "k8s.io/api/core/v1"
	rbac "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/rest"

	adapter "github.com/codename-dev/codename/internal/adapters/kubernetes"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports/runtime"
	planner "github.com/codename-dev/codename/internal/runtimeplan/kubernetes"
)

func TestConnectorNamespaceRBACOnK3s(t *testing.T) {
	fixture := openConnector(t)
	config := runtimeConfig(t, fixture.admin, fixture.namespace)
	config.Evidence = nil
	third := createNamespaceForRBAC(t, fixture)
	var writes atomic.Int32
	limited := rest.CopyConfig(fixture.restricted)
	limited.Wrap(func(base http.RoundTripper) http.RoundTripper { return &countNamespaceWrites{base, &writes} })
	prove := func() (*adapter.Executor, runtime.CapabilitySet) {
		t.Helper()
		executor, err := adapter.New(limited, config)
		check(t, err)
		executor.ProveEvidence(t.Context())
		t.Cleanup(func() { check(t, executor.Close()) })
		caps, err := executor.Capabilities(t.Context(), config.Target)
		check(t, err)
		return executor, caps
	}
	_, caps := prove()
	if slices.ContainsFunc(caps.Diagnostics, func(d runtime.Diagnostic) bool { return strings.HasPrefix(d.Field, "rbac_") }) {
		t.Fatalf("the normal third namespace prevented RBAC proof: %v", caps.Diagnostics)
	}
	grantThirdNamespaceRead(t, fixture, third)
	view, caps := prove()
	if !slices.ContainsFunc(caps.Diagnostics, func(d runtime.Diagnostic) bool { return d.Field == "rbac_permissions" }) {
		t.Fatalf("third namespace permission was not detected: %v", caps.Diagnostics)
	}
	if config.Profile == runtime.ProfileGateway && caps.GatewayHostname != hostname {
		t.Fatalf("approved Gateway did not stay readable: %v", caps.Diagnostics)
	}
	assertNamespaceWriteRejected(t, view, config)
	if writes.Load() != 0 {
		t.Fatalf("observation-only work attempted %d runtime writes", writes.Load())
	}
}

func createNamespaceForRBAC(t *testing.T, fixture connectorFixture) string {
	t.Helper()
	namespaces := fixture.admin.CoreV1().Namespaces()
	third, err := namespaces.Create(t.Context(), &core.Namespace{ObjectMeta: meta.ObjectMeta{
		Name: fixture.namespace + "-rbac-third", Labels: map[string]string{"codename.example/test-run": fixture.namespace},
	}}, meta.CreateOptions{})
	check(t, err)
	t.Cleanup(func() {
		ctx := context.WithoutCancel(t.Context())
		check(t, namespaces.Delete(ctx, third.Name, meta.DeleteOptions{Preconditions: &meta.Preconditions{UID: &third.UID}}))
		check(t, wait.PollUntilContextTimeout(ctx, 250*time.Millisecond, 45*time.Second, true, func(ctx context.Context) (bool, error) {
			_, err := namespaces.Get(ctx, third.Name, meta.GetOptions{})
			if apierrors.IsNotFound(err) {
				return true, nil
			}
			return false, err
		}))
	})
	return third.Name
}

func grantThirdNamespaceRead(t *testing.T, fixture connectorFixture, namespace string) {
	t.Helper()
	policy := fixture.admin.RbacV1()
	const grant = "connector-rbac-test"
	_, err := policy.Roles(namespace).Create(t.Context(), &rbac.Role{ObjectMeta: meta.ObjectMeta{Name: grant},
		Rules: []rbac.PolicyRule{{APIGroups: []string{""}, Resources: []string{"secrets"}, ResourceNames: []string{"named"}, Verbs: []string{"get"}}},
	}, meta.CreateOptions{})
	check(t, err)
	_, err = policy.RoleBindings(namespace).Create(t.Context(), &rbac.RoleBinding{ObjectMeta: meta.ObjectMeta{Name: grant},
		Subjects: []rbac.Subject{{Kind: rbac.ServiceAccountKind, Name: os.Getenv("R3B_CONNECTOR"), Namespace: fixture.namespace}},
		RoleRef:  rbac.RoleRef{APIGroup: rbac.GroupName, Kind: "Role", Name: grant},
	}, meta.CreateOptions{})
	check(t, err)
	awaitAccess(t, fixture, authorization.ResourceAttributes{Namespace: namespace, Resource: "secrets", Name: "named", Verb: "get"}, true)
}

func assertNamespaceWriteRejected(t *testing.T, executor *adapter.Executor, config adapter.Config) {
	t.Helper()
	placement := fixturePlacement(config.Target)
	configureReferenceFixture(t, &placement)
	plan, err := (planner.Planner{}).Plan(placement, observationWithCapability(config.Target, config.Profile))
	check(t, err)
	if len(plan.Actions) != 2 {
		t.Fatalf("expected prepare and shift: %v", plan.Actions)
	}
	actions := plan.Actions
	if config.Profile == runtime.ProfileGateway {
		actions = append(actions, gatewayRouteAction(t, executor, placement, hostname))
	}
	for _, action := range actions {
		receipt, err := executor.Apply(t.Context(), envelope(t, config.Target, action))
		if !errors.Is(err, runtime.ErrObservationOnly) || errcode.Of(err) != errcode.RUN002 ||
			receipt.Outcome != runtime.OutcomeRejected || !strings.Contains(err.Error(), "rbac_permissions") {
			t.Fatalf("write without namespace proof: %+v %v", receipt, err)
		}
	}
}

type countNamespaceWrites struct {
	base   http.RoundTripper
	writes *atomic.Int32
}

func (c *countNamespaceWrites) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.Method != http.MethodGet && request.Method != http.MethodHead &&
		strings.Contains(request.URL.Path, "/namespaces/") && request.URL.Query().Get("dryRun") == "" {
		c.writes.Add(1)
	}
	return c.base.RoundTrip(request)
}
