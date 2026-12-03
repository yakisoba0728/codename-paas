//go:build integration

package kubernetes_test

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	adapter "github.com/codename-dev/codename/internal/adapters/kubernetes"
	cprest "github.com/codename-dev/codename/internal/cp/rest"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/codename-dev/codename/internal/transport/clusterverify"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
)

func TestVerifyClusterRESTOnK3s(t *testing.T) {
	namespace := os.Getenv("R3B_NAMESPACE")
	if !strings.HasPrefix(namespace, "cdn-it-") {
		t.Fatal("run with a disposable k3s fixture")
	}
	credentials, admin, err := testkit.OpenK3s(os.Getenv("KUBECONFIG"))
	check(t, err)
	owned, err := admin.CoreV1().Namespaces().Get(t.Context(), namespace, meta.GetOptions{})
	check(t, err)
	if owned.Labels["codename.example/test-run"] != namespace {
		t.Fatal("unexpected fixture namespace owner")
	}
	limited, err := testkit.K3sServiceAccount(t.Context(), admin, credentials, namespace, os.Getenv("R3B_CONNECTOR"))
	check(t, err)
	config := runtimeConfig(t, admin, namespace)
	ready, err := adapter.New(limited, config)
	check(t, err)
	unverified := config
	if config.Profile == runtime.ProfileGateway {
		unverified.Listener = "webalternate"
	} else {
		unverified.Evidence = nil
	}
	blocked, err := adapter.New(limited, unverified)
	check(t, err)

	org, verified, rejected := work.ID{21}, work.ID{22}, work.ID{23}
	mux := verifyClusterFixture(t, org, map[work.ID]cprest.ClusterBinding{
		verified: {OrganizationID: org, ClusterID: verified, Target: config.Target, Verifier: ready},
		rejected: {OrganizationID: org, ClusterID: rejected, Target: config.Target, Verifier: blocked},
	})
	doVerify(t, mux, org, verified, http.StatusOK, "ChecksPassed")
	doVerify(t, mux, org, rejected, http.StatusUnprocessableEntity, "E-RUN-002")
	if binary := os.Getenv("R3B_CLUSTER_VERIFIER_BINARY"); binary != "" {
		t.Run("AgentProcess", func(t *testing.T) {
			mux := verifyClusterFixture(t, org, map[work.ID]cprest.ClusterBinding{
				verified: {OrganizationID: org, ClusterID: verified, Target: config.Target, Verifier: processVerifier(t, binary, limited, config)},
				rejected: {OrganizationID: org, ClusterID: rejected, Target: config.Target, Verifier: processVerifier(t, binary, limited, unverified)},
			})
			doVerify(t, mux, org, verified, http.StatusOK, "ChecksPassed")
			doVerify(t, mux, org, rejected, http.StatusUnprocessableEntity, "E-RUN-002")
		})
	}
	placement := fixturePlacement(config.Target)
	placement.Resource.ID, placement.ApplicationID = work.ID{25}, work.ID{25}
	assertUnverifiedTargetWritesRejected(t, limited, unverified, placement)
}

func processVerifier(t *testing.T, binary string, limited *rest.Config, config adapter.Config) runtime.ClusterVerifier {
	t.Helper()
	root := t.TempDir()
	caPath, tokenPath := filepath.Join(root, "ca.pem"), filepath.Join(root, "token")
	ca := limited.CAData
	if len(ca) == 0 {
		var err error
		ca, err = os.ReadFile(limited.CAFile)
		check(t, err)
	}
	check(t, os.WriteFile(caPath, ca, 0o600))
	check(t, os.WriteFile(tokenPath, []byte(limited.BearerToken), 0o600))

	encode := func(value any) jsontext.Value {
		out, err := json.Marshal(value)
		check(t, err)
		return out
	}
	routing := map[string]any{
		"Namespace": config.Namespace, "WorkloadServiceAccount": config.WorkloadServiceAccount,
		"Profile": config.Profile, "EnableExperimentalIngress": config.EnableExperimentalIngress,
		"Class": config.Class, "Controller": config.Controller, "TLSSecret": config.TLSSecret,
		"gatewayName": config.GatewayName, "gatewayNamespace": config.GatewayNamespace,
		"gatewayListener": config.GatewayListener, "listener": config.Listener,
	}
	evidence := adapter.Evidence{}
	if config.Evidence != nil {
		evidence = config.Evidence(t.Context(), config.Target)
	}
	return clusterverify.New(binary, clusterverify.Request{
		Installation: config.Installation, Target: config.Target,
		Account: encode(adapter.ServiceAccount{Server: limited.Host, CAFile: caPath, TokenFile: tokenPath}),
		Routing: encode(routing), Evidence: encode(evidence),
	})
}

func verifyClusterFixture(t *testing.T, org work.ID, bindings map[work.ID]cprest.ClusterBinding) string {
	t.Helper()
	management, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	check(t, err)
	t.Cleanup(func() { _ = management.Close() })
	local, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	check(t, err)
	t.Cleanup(func() { _ = local.Close() })
	origin := "http://" + management.Addr().String()
	principal, err := model.NewSubject(model.SubjectID(work.ID{24}), model.SubjectHuman)
	check(t, err)
	routes, err := cprest.New(t.Context(), cprest.Config{ManagementOrigin: origin, AccessProfile: "local"},
		cprest.Dependencies{
			ReadAccess: func(context.Context) (cprest.AccessState, error) { return cprest.AccessState{Ready: true}, nil },
			Authorize: func(_ context.Context, auth cprest.Authorization) (ports.Principal, error) {
				if auth.Operation != "verifyCluster" || auth.Policy != "inventory:read" || auth.OrganizationID != org.String() {
					return ports.Principal{}, errcode.AUTH002
				}
				return principal, nil
			},
			StartLogin: func(context.Context, server.LoginInput) (server.MFAChallenge, error) {
				return server.MFAChallenge{}, errcode.AUTH001
			},
			FinishLogin: func(context.Context, server.MFAInput) (server.SessionIssued, error) {
				return server.SessionIssued{}, errcode.AUTH001
			},
			CreateToken: func(context.Context, server.CreateTokenRequestObject) (server.TokenIssued, error) {
				return server.TokenIssued{}, errcode.AUTH002
			},
			BootstrapBegin: func(context.Context, secretvalue.Value, server.BootstrapBegin) (server.BootstrapChallenge, error) {
				return server.BootstrapChallenge{}, errcode.AUTH002
			},
			BootstrapComplete: func(context.Context, secretvalue.Value, server.BootstrapComplete) (server.BootstrapResult, error) {
				return server.BootstrapResult{}, errcode.AUTH002
			},
			ResolveCluster: func(_ context.Context, actor ports.Principal, organization, cluster work.ID) (cprest.ClusterBinding, error) {
				binding, ok := bindings[cluster]
				if actor.ID() != principal.ID() || organization != org || !ok {
					return cprest.ClusterBinding{}, errcode.RES001
				}
				return binding, nil
			},
		})
	check(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- routes.Serve(ctx, management, local, nil) }()
	t.Cleanup(func() { cancel(); check(t, <-done) })
	return origin
}

func doVerify(t *testing.T, origin string, org, cluster runtime.ID, status int, expected string) {
	t.Helper()
	address := origin + "/api/v1/organizations/" + org.String() + "/clusters/" + cluster.String() + "/verify"
	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, address, strings.NewReader("{}"))
	check(t, err)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer lab-session")
	client := &http.Client{Timeout: 12 * time.Second}
	response, err := client.Do(request)
	check(t, err)
	defer func() { check(t, response.Body.Close()) }()
	body, err := io.ReadAll(response.Body)
	check(t, err)
	if response.StatusCode != status || !strings.Contains(string(body), expected) {
		t.Fatalf("VerifyCluster = %d %s, want %d %s", response.StatusCode, body, status, expected)
	}
	t.Logf("VerifyCluster HTTP %d, %s", response.StatusCode, expected)
}
