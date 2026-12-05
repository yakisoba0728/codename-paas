package bootstrap

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	kubeexec "github.com/codename-dev/codename/internal/adapters/kubernetes"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	kubeplan "github.com/codename-dev/codename/internal/runtimeplan/kubernetes"
)

func TestRunConfiguredRuntime(t *testing.T) {
	t.Setenv("CODENAME_BOOT_SMOKE", "1")
	const registration = `"installationId":"01000000-0000-0000-0000-000000000000",` +
		`"targetId":"02000000-0000-0000-0000-000000000000","agentId":"03000000-0000-0000-0000-000000000000"`
	for _, test := range []struct {
		name string
		raw  string
		want int
		log  string
	}{
		{"absent backend", `{"role":"workload","runtime":"docker",` + registration + `}`, 2, string(errcode.RUN001)},
		{"null registration", `null`, 2, string(errcode.AGENT001)},
		{"swarm starts without backend", `{"role":"cluster-connector","runtime":"swarm",` + registration + `}`, 0, "bootstrap started"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv(runtimeConfigEnv, test.raw)
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			var output bytes.Buffer
			code := Run(ctx, []string{"--gateway", "https://gateway.example"}, &output)
			if code != test.want || !strings.Contains(output.String(), test.log) {
				t.Fatalf("agent startup = %d, %q; want %d and %q", code, output.String(), test.want, test.log)
			}
		})
	}
}

func TestOpenRuntimeUnavailable(t *testing.T) {
	config := registeredRuntime(work.RoleWorkload, work.RuntimeDocker)
	components, err := OpenRuntime(t.Context(), config)
	assertRuntimeError(t, components, err, errcode.RUN001)

	config.DockerSocket = filepath.Join(t.TempDir(), "missing.sock")
	components, err = OpenRuntime(t.Context(), config)
	assertRuntimeError(t, components, err, errcode.AGENT002)
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing socket cause = %v", err)
	}
}

func TestOpenRuntimeDockerSocketPermission(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("the root user can connect to a socket with mode 000")
	}
	path := filepath.Join(t.TempDir(), "engine.sock")
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}

	config := registeredRuntime(work.RoleWorkload, work.RuntimeDocker)
	config.DockerSocket = path
	components, err := OpenRuntime(t.Context(), config)
	assertRuntimeError(t, components, err, errcode.AGENT002)
	if errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("expected socket permission failure before reaching the listener")
	}
}

func TestOpenRuntimeKubernetesServiceAccount(t *testing.T) {
	for _, test := range []struct {
		name string
		deny bool
	}{
		{name: "restricted namespace"},
		{name: "forbidden namespace", deny: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := registeredRuntime(work.RoleClusterConnector, work.RuntimeKubernetes)
			config.DockerSocket = filepath.Join(t.TempDir(), "unused.sock")
			config.Kubernetes = serviceAccountFixture(t, test.deny)
			components, err := OpenRuntime(t.Context(), config)
			if test.deny {
				assertRuntimeError(t, components, err, errcode.AGENT002)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = components.Close() })
			if _, ok := components.Planner.(kubeplan.Planner); !ok {
				t.Fatalf("Kubernetes planner = %T", components.Planner)
			}
			if _, ok := components.Executor.(*kubeexec.Executor); !ok {
				t.Fatalf("Kubernetes executor = %T", components.Executor)
			}
			caps, err := components.Executor.Capabilities(t.Context(), config.Target)
			if err != nil || caps.Runtime != work.RuntimeKubernetes || caps.Version != "v1.37.2+k3s1" || len(caps.Diagnostics) == 0 {
				t.Fatalf("Kubernetes observation-only capabilities = %+v, %v", caps, err)
			}
			assertProvedEvidence(t, caps)
		})
	}
}

// assertProvedEvidence checks that the connector proved what its ServiceAccount
// can review and left the rest unproved.
func assertProvedEvidence(t *testing.T, caps runtime.CapabilitySet) {
	t.Helper()
	var unproved []string
	for _, diagnostic := range caps.Diagnostics {
		unproved = append(unproved, diagnostic.Field)
	}
	if slices.ContainsFunc([]string{"evidence_expiry", "restricted_rbac", "rbac_incomplete", "rbac_permissions", "cert_manager"}, func(field string) bool { return slices.Contains(unproved, field) }) ||
		!slices.Contains(unproved, "network_policy") || !slices.Contains(unproved, "secrets_encryption") {
		t.Fatalf("a connector that proved its RBAC and cert-manager leaves %v", unproved)
	}
}

func TestOpenRuntimeSwarmNeedsNoBackend(t *testing.T) {
	config := registeredRuntime(work.RoleClusterConnector, work.RuntimeSwarm)
	config.DockerSocket, config.Kubernetes = "unused", &KubernetesRuntimeConfig{}
	components, err := OpenRuntime(t.Context(), config)
	if err != nil {
		t.Fatal(err)
	}
	caps, err := components.Executor.Capabilities(t.Context(), config.Target)
	if err != nil || !caps.Unsupported {
		t.Fatalf("Swarm capabilities = %+v, %v", caps, err)
	}
}

func registeredRuntime(role work.AgentRole, kind work.RuntimeKind) RuntimeConfig {
	return RuntimeConfig{
		Role: role, Installation: work.ID{1},
		Target: work.TargetRef{Kind: kind, TargetID: work.ID{2}, AgentID: work.ID{3}},
	}
}

func assertRuntimeError(t *testing.T, components RuntimeComponents, err error, code errcode.Code) {
	t.Helper()
	if !errors.Is(err, code) || components != (RuntimeComponents{}) {
		t.Fatalf("runtime startup = %+v, %v; want no components and %v", components, err, code)
	}
}

func serviceAccountFixture(t *testing.T, deny bool) *KubernetesRuntimeConfig {
	t.Helper()
	const token = "fixture-service-account"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			t.Error("Kubernetes request did not use the configured service account")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/version":
			_, _ = io.WriteString(w, `{"gitVersion":"v1.37.2+k3s1"}`)
		case "/api/v1/namespaces":
			if r.URL.Query().Get("watch") == "true" {
				w.WriteHeader(http.StatusOK)
				if http.NewResponseController(w).Flush() == nil {
					<-r.Context().Done()
				}
				return
			}
			_, _ = io.WriteString(w, `{"apiVersion":"v1","kind":"NamespaceList","metadata":{"resourceVersion":"10"},`+
				`"items":[{"metadata":{"name":"workloads","uid":"workloads-uid"}}]}`)
		case "/api/v1/namespaces/workloads":
			if deny {
				w.WriteHeader(http.StatusForbidden)
				_, _ = io.WriteString(w, `{"apiVersion":"v1","kind":"Status","status":"Failure","reason":"Forbidden","code":403}`)
				return
			}
			_, _ = io.WriteString(w, `{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"workloads","labels":{"pod-security.kubernetes.io/enforce":"restricted"}}}`)
		case "/apis/authentication.k8s.io/v1/selfsubjectreviews":
			_, _ = io.WriteString(w, `{"apiVersion":"authentication.k8s.io/v1","kind":"SelfSubjectReview",`+
				`"status":{"userInfo":{"username":"system:serviceaccount:workloads:connector"}}}`)
		case "/apis/authorization.k8s.io/v1/selfsubjectrulesreviews":
			// The chart's ingress Role in the connector namespace.
			_, _ = io.WriteString(w, `{"status":{"incomplete":false,"resourceRules":[`+
				`{"apiGroups":["apps"],"resources":["deployments"],"verbs":["get","list","create","patch","delete"]},`+
				`{"apiGroups":["discovery.k8s.io"],"resources":["endpointslices"],"verbs":["get","list","watch"]},`+
				`{"apiGroups":[""],"resources":["pods"],"verbs":["get","list","watch"]},`+
				`{"apiGroups":["apps"],"resources":["replicasets"],"verbs":["get","list","watch"]},`+
				`{"apiGroups":[""],"resources":["services"],"verbs":["get","create","update","patch"]},`+
				`{"apiGroups":["networking.k8s.io"],"resources":["ingresses"],"verbs":["get","create","patch"]}]}}`)
		case "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews":
			_, _ = io.WriteString(w, `{"status":{"allowed":false}}`)
		case "/apis/cert-manager.io/v1":
			_, _ = io.WriteString(w, `{"apiVersion":"v1","kind":"APIResourceList","groupVersion":"cert-manager.io/v1",`+
				`"resources":[{"name":"certificates"},{"name":"issuers"},{"name":"clusterissuers"}]}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)
	dir := t.TempDir()
	caFile, tokenFile := filepath.Join(dir, "ca.crt"), filepath.Join(dir, "token")
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	if err := os.WriteFile(caFile, certificate, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tokenFile, []byte(token), 0o600); err != nil {
		t.Fatal(err)
	}
	return &KubernetesRuntimeConfig{
		ServiceAccount: kubeexec.ServiceAccount{Server: server.URL, CAFile: caFile, TokenFile: tokenFile},
		Routing: kubeexec.Config{
			Namespace: "workloads", Profile: runtime.ProfileIngress, EnableExperimentalIngress: true,
			Class: "fixture", TLSSecret: "fixture-tls", Controller: "fixture.example/controller",
		},
	}
}

// The registration and the command line are all an agent process reads. Neither
// may vouch for the cluster: evidence comes only from a verifier in the process.
func TestRegistrationCannotCarryClusterEvidence(t *testing.T) {
	fixture := serviceAccountFixture(t, false).ServiceAccount
	register := func(routing string) {
		t.Setenv(runtimeConfigEnv, fmt.Sprintf(`{"role":"cluster-connector","runtime":"kubernetes",`+
			`"installationId":"01000000-0000-0000-0000-000000000000","targetId":"02000000-0000-0000-0000-000000000000",`+
			`"agentId":"03000000-0000-0000-0000-000000000000","kubernetes":{"serviceAccount":{"server":%q,"caFile":%q,"tokenFile":%q},`+
			`"routing":{"Namespace":"workloads","Profile":"ingress","EnableExperimentalIngress":true,"Class":"fixture",`+
			`"TLSSecret":"fixture-tls","Controller":"fixture.example/controller"%s}}}`, fixture.Server, fixture.CAFile, fixture.TokenFile, routing))
	}
	register("")
	components, err := openConfiguredRuntime(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = components.Close() })
	caps, err := components.Executor.Capabilities(t.Context(), work.TargetRef{Kind: work.RuntimeKubernetes, TargetID: work.ID{2}, AgentID: work.ID{3}})
	if err != nil || len(caps.Diagnostics) == 0 {
		t.Fatalf("a registered connector is not observation-only: %+v, %v", caps, err)
	}
	for _, member := range []string{
		`"Evidence":true`, `"Evidence":{}`, `"Evidence":null`, `"evidence":true`,
		`"Evidence":{"SecretsEncrypted":true,"RestrictedRBAC":true,"NetworkPolicyEnforced":true,"CertificateReady":true,"IngressControllerReady":true}`,
		`"Probe":{}`,
	} {
		register("," + member)
		components, err := openConfiguredRuntime(t.Context())
		assertRuntimeError(t, components, err, errcode.AGENT001)
	}
	register("")
	var output bytes.Buffer
	if code := Run(t.Context(), []string{"--gateway", "https://gateway.example", "--cluster-evidence=verified"}, &output); code != 2 ||
		!strings.Contains(output.String(), usage) {
		t.Fatalf("an evidence argument started the agent: %d, %q", code, output.String())
	}
}

// T-KR15, R-KR13: Ingress stays read-only in v0.1. The product registration,
// as the connector chart renders it, has no experimental Ingress switch, so
// an Ingress profile there is a configuration error and the connector does
// not start; with the gateway profile the same registration starts.
func TestProductRegistrationRefusesIngressProfile(t *testing.T) {
	fixture := serviceAccountFixture(t, false).ServiceAccount
	register := func(profile string) {
		t.Setenv(runtimeConfigEnv, fmt.Sprintf(`{"role":"cluster-connector","runtime":"kubernetes",`+
			`"installationId":"01000000-0000-0000-0000-000000000000","targetId":"02000000-0000-0000-0000-000000000000",`+
			`"agentId":"03000000-0000-0000-0000-000000000000","kubernetes":{"serviceAccount":{"server":%q,"caFile":%q,"tokenFile":%q},`+
			`"routing":{"Namespace":"workloads","WorkloadServiceAccount":"codename-workload","Profile":%q,"Class":"fixture",`+
			`"Controller":"fixture.example/controller","gatewayName":"edge","gatewayNamespace":"edge","gatewayListener":"websecure",`+
			`"listener":"websecure","TLSSecret":"fixture-tls"}}}`, fixture.Server, fixture.CAFile, fixture.TokenFile, profile))
	}
	register(runtime.ProfileIngress)
	components, err := openConfiguredRuntime(t.Context())
	if err == nil || components != (RuntimeComponents{}) {
		_ = components.Close()
		t.Fatalf("a product registration with the Ingress profile started a connector: %v", err)
	}
	register(runtime.ProfileGateway)
	components, err = openConfiguredRuntime(t.Context())
	if err != nil {
		t.Fatalf("the gateway registration did not start: %v", err)
	}
	_ = components.Close()
}
