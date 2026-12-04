//go:build linux && integration

package e2e

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/execargv"
	"github.com/codename-dev/codename/internal/platform/requestproof"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/moby/moby/client"
)

const (
	ch17ProviderHostname = "api.cloudflare.com"
	ch17ProviderAccount  = "123456789012345678901234567890ab"
	ch17ProviderZone     = "abcdefabcdefabcdefabcdefabcdefab"
	ch17MaterialSocket   = "/run/codename/provider-material/worker.sock"
	ch17ProviderRole     = "ch17-provider"
)

type ch17Provider struct {
	stack *fullStack
	dir   string
	token string
}

type ch17Call struct {
	At         time.Time
	Kind       string
	Method     string
	Status     int
	Credential bool
}

func (f *ch17Provider) prepare(s *fullStack) {
	t := s.t
	t.Helper()
	f.stack, f.dir, f.token = s, filepath.Join(s.lab.dir, "cloudflare"), rand.Text()
	require(t, os.Mkdir(f.dir, 0o700))
	f.mode(t, "healthy")
	certificate, key := s.lab.issue(ch17ProviderHostname)
	for name, content := range map[string][]byte{"tls.crt": certificate, "tls.key": key, "token": []byte(f.token), "calls": nil} {
		require(t, os.WriteFile(filepath.Join(f.dir, name), content, 0o600))
	}
	clear(key)
	s.canary("the provider token", []byte(f.token))

	binary := filepath.Join(s.dir, "bin", "ch17-provider")
	if output, err := execargv.RunProductFixtureGo(s.ctx, "test", "-c", "-trimpath", "-o", binary, module+"test/e2e/ch17fixture"); err != nil {
		t.Fatalf("build the provider fixture: %v: %s", err, output)
	}
	// Register the provider's public name at a free address in the isolated role network.
	address := s.lab.hostAddress(echoHost).Next()
	occupied := slices.Collect(maps.Values(s.lab.addresses))
	for slices.Contains(occupied, address) {
		address = address.Next()
	}
	if !s.lab.subnet.Contains(address.Next()) {
		t.Fatal("no lab address available for the provider")
	}
	s.lab.addresses[ch17ProviderHostname] = address
	owner := strconv.Itoa(os.Geteuid())
	uid := owner + ":" + strconv.Itoa(os.Getegid())
	s.removeOnCleanup(ch17ProviderRole)
	s.run("-d", "--name", s.container(ch17ProviderRole), "--network", s.lab.name, "--ip", address.String(),
		"--user", uid, "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--read-only",
		"--sysctl", "net.ipv4.ip_unprivileged_port_start=443",
		"-v", f.dir+":/lab", "-v", binary+":/provider:ro", "-e", "CODENAME_E2E_CH17_PROVIDER=1",
		"--entrypoint", "/provider", testkit.OCIImage, "-test.run=^TestProviderFixture$", "-test.timeout=3h")

	socketDirectory := filepath.Join(s.dir, "run", "provider-material")
	require(t, os.Mkdir(socketDirectory, 0o750))
	require(t, os.Chmod(socketDirectory, os.ModeSetgid|0o750))
	common := []string{"-v", socketDirectory + ":/run/codename/provider-material",
		"-e", "CODENAME_PROVIDER_MATERIAL_SOCKET=" + ch17MaterialSocket}
	s.roleOptions = map[string][]string{
		"api":    append(slices.Clone(common), "-e", "CODENAME_PROVIDER_MATERIAL_WORKER_UID="+strconv.Itoa(workerUID)),
		"worker": append(slices.Clone(common), "-e", "CODENAME_PROVIDER_MATERIAL_API_UID="+owner),
	}
}

func (f *ch17Provider) mode(t *testing.T, mode string) {
	t.Helper()
	temp := filepath.Join(f.dir, "mode.next")
	require(t, os.WriteFile(temp, []byte(mode), 0o600))
	require(t, os.Rename(temp, filepath.Join(f.dir, "mode")))
}

func (f *ch17Provider) calls(t *testing.T) []ch17Call {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(f.dir, "calls"))
	require(t, err)
	var calls []ch17Call
	decoder := json.NewDecoder(bytes.NewReader(data))
	for {
		var call ch17Call
		err := decoder.Decode(&call)
		if errors.Is(err, io.EOF) {
			return calls
		}
		require(t, err)
		calls = append(calls, call)
	}
}

func (f *ch17Provider) registerCredential(t *testing.T) work.ID {
	t.Helper()
	s := f.stack
	reply := s.plan(t, "/api/v1/organizations/"+s.org+"/secret-refs/value/plan", map[string]any{
		"baseGeneration": 0, "key": "CH17_PROVIDER", "purpose": "provider-cloudflare", "value": f.token,
	})
	var plan server.ChangePlan
	decode(t, reply, http.StatusCreated, "prepare the provider credential", &plan)
	digest, err := requestproof.ApplyDigest(plan.Status.Digest, "")
	require(t, err)
	proof := s.stepUp(t, "applyChangePlan", work.ID(plan.Spec.SubjectRef.Uid), digest)
	headers := idempotentWith(proof)
	headers["If-Match"] = reply.etag
	var operation server.Operation
	decode(t, s.api.call(t, http.MethodPost, "/api/v1/change-plans/"+plan.Metadata.Uid.String()+"/apply",
		s.owner.session, server.ApplyInput{}, headers), http.StatusAccepted, "apply the provider credential", &operation)
	operation = f.waitOperation(t, operation)
	if operation.Status.Phase != "Succeeded" {
		t.Fatalf("credential operation ended in %s", operation.Status.Phase)
	}
	return work.ID(plan.Metadata.Uid)
}

func (f *ch17Provider) connect(t *testing.T, name string, credential work.ID) (string, server.Operation) {
	t.Helper()
	s := f.stack
	path := "/api/v1/organizations/" + s.org + "/provider-accounts"
	reply := s.plan(t, path+"/connect/plan", server.ProviderAccountPlan{
		Name: server.Name(name), BaseGeneration: 0, Spec: server.ProviderAccountSpec{
			Type: "cloudflare", AccountId: ch17ProviderAccount, CredentialRef: server.UID(credential), ZoneRefs: new([]string{ch17ProviderZone}),
		},
	})
	var plan server.ChangePlan
	decode(t, reply, http.StatusCreated, "plan the provider connection", &plan)
	var operation server.Operation
	decode(t, s.apply(t, reply), http.StatusAccepted, "apply the provider connection", &operation)
	return path + "/" + plan.Spec.SubjectRef.Uid.String(), operation
}

func (f *ch17Provider) waitOperation(t *testing.T, operation server.Operation) server.Operation {
	t.Helper()
	s := f.stack
	path := "/api/v1/operations/" + operation.Metadata.Uid.String()
	deadline := time.Now().Add(time.Minute)
	for time.Now().Before(deadline) {
		decode(t, s.api.call(t, http.MethodGet, path, s.owner.session, nil, nil), http.StatusOK, "read provider operation", &operation)
		switch operation.Status.Phase {
		case "Succeeded", "Failed", "Held":
			return operation
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("operation %s did not settle: %s", operation.Metadata.Uid, operation.Status.Phase)
	return server.Operation{}
}

func (f *ch17Provider) account(t *testing.T, path string) server.ProviderAccount {
	t.Helper()
	var account server.ProviderAccount
	decode(t, f.stack.api.call(t, http.MethodGet, path, f.stack.owner.session, nil, nil), http.StatusOK, "read the provider account", &account)
	return account
}

func (f *ch17Provider) condition(t *testing.T, path string) server.Condition {
	t.Helper()
	var verification server.Verification
	s := f.stack
	decode(t, s.api.call(t, http.MethodPost, path+"/verify", s.owner.session, map[string]any{}, nil),
		http.StatusOK, "read the provider scope check", &verification)
	if len(verification.Conditions) != 1 {
		t.Fatalf("expected one provider scope condition, got %d", len(verification.Conditions))
	}
	return verification.Conditions[0]
}

func (f *ch17Provider) requireCalls(t *testing.T, start int, expected ...string) []ch17Call {
	t.Helper()
	calls := f.calls(t)[start:]
	kinds := make([]string, len(calls))
	for i, call := range calls {
		kinds[i] = call.Kind
		if !call.Credential || call.Method != http.MethodGet {
			t.Fatalf("unexpected provider effect: %+v", call)
		}
	}
	if !slices.Equal(kinds, expected) {
		t.Fatalf("provider requests = %v, want %v", kinds, expected)
	}
	return calls
}

func (f *ch17Provider) requireReady(t *testing.T, path string, operation server.Operation) {
	t.Helper()
	account := f.account(t, path)
	if operation.Status.Phase != "Succeeded" || account.Status.Phase != "Ready" || account.Status.ObservedGeneration != 1 ||
		f.condition(t, path).Reason != "ScopeVerified" {
		t.Fatalf("approved provider did not become ready: operation %s, account %s generation %d",
			operation.Status.Phase, account.Status.Phase, account.Status.ObservedGeneration)
	}
}

func (f *ch17Provider) checkRejected(t *testing.T, credential work.ID,
	mode string, condition string, calls []string,
) {
	t.Helper()
	f.mode(t, mode)
	start := len(f.calls(t))
	path, operation := f.connect(t, "ch17-"+mode, credential)
	operation = f.waitOperation(t, operation)
	account := f.account(t, path)
	observed := f.condition(t, path)
	if operation.Status.Phase != "Failed" || account.Status.Phase == "Ready" || observed.Reason != condition {
		t.Fatalf("unexpected refusal: operation %s, account %s, condition %+v",
			operation.Status.Phase, account.Status.Phase, observed)
	}
	f.requireCalls(t, start, calls...)
}

func (f *ch17Provider) checkRetry(t *testing.T, credential work.ID, mode string, status int) {
	t.Helper()
	f.mode(t, mode)
	start := len(f.calls(t))
	path, operation := f.connect(t, "ch17-"+mode, credential)
	deadline := time.Now().Add(15 * time.Second)
	for len(f.calls(t)) == start && time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
	}
	initial := f.requireCalls(t, start, "verify")
	if initial[0].Status != status || f.account(t, path).Status.Phase != "Pending" || f.condition(t, path).Reason != "ScopePending" {
		t.Fatal("the first error did not leave the provider pending")
	}
	f.mode(t, "healthy")
	f.requireReady(t, path, f.waitOperation(t, operation))
	last := f.requireCalls(t, start, "verify", "verify", "policy", "zone")
	if delay := last[1].At.Sub(last[0].At); delay < 4*time.Second {
		t.Fatalf("the worker retried after %s, before the provider's Retry-After of 4 seconds", delay)
	}
	t.Logf("공급자 HTTP %d 뒤 Retry-After를 지켰고 범위 확인이 완료됨", status)
}

func (f *ch17Provider) requireCleanup(t *testing.T) {
	t.Helper()
	s := f.stack
	if s == nil {
		return
	}
	if _, err := os.Stat(s.dir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the stack directory was not removed: %v", err)
	}
	docker, err := client.New(client.FromEnv)
	require(t, err)
	defer func() { require(t, docker.Close()) }()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	containers, err := docker.ContainerList(ctx, client.ContainerListOptions{All: true})
	require(t, err)
	networks, err := docker.NetworkList(ctx, client.NetworkListOptions{})
	require(t, err)
	belongs := func(name string) bool {
		name = strings.TrimPrefix(name, "/")
		if strings.HasPrefix(name, s.prefix+"-") {
			return true
		}
		for _, daemon := range s.dind {
			if name == daemon.Name || strings.HasPrefix(name, daemon.Name+"-") {
				return true
			}
		}
		return false
	}
	for _, item := range containers.Items {
		for _, name := range item.Names {
			if belongs(name) {
				t.Errorf("the fixture left container %s", name)
			}
		}
	}
	for _, item := range networks.Items {
		if belongs(item.Name) {
			t.Errorf("the fixture left network %s", item.Name)
		}
	}
}

func TestCH17ProviderRuntime(t *testing.T) {
	var fixture ch17Provider
	t.Cleanup(func() { fixture.requireCleanup(t) })
	s := startFullStack(t, fixture.prepare)
	credential := fixture.registerCredential(t)
	path, operation := fixture.connect(t, "ch17-control", credential)
	operation = fixture.waitOperation(t, operation)
	fixture.requireReady(t, path, operation)
	fixture.requireCalls(t, 0, "verify", "policy", "zone")
	t.Log("출시 worker가 승인 계정의 랩 TLS 공급자와 인증·권한·존을 확인함")

	node := s.enrollNode(t, "ch17", s.daemons()[0])
	engine, issued := node.engineState(t), s.issuance(t)
	for _, item := range []struct {
		mode, condition string
		calls           []string
	}{
		{"denied", "ScopeUnverified", []string{"verify"}},
		{"foreign-policy", "ScopeUnverified", []string{"verify", "policy"}},
		{"foreign-zone", "ScopeUnverified", []string{"verify", "policy", "zone"}},
		{"redirect", "ScopePending", []string{"verify"}},
	} {
		t.Run(item.mode, func(t *testing.T) {
			fixture.checkRejected(t, credential, item.mode, item.condition, item.calls)
		})
	}
	t.Run("rate-limit", func(t *testing.T) { fixture.checkRetry(t, credential, "rate-limit", http.StatusTooManyRequests) })
	t.Run("unavailable", func(t *testing.T) { fixture.checkRetry(t, credential, "unavailable", http.StatusServiceUnavailable) })
	if !slices.Equal(node.engineState(t), engine) || !maps.Equal(s.issuance(t), issued) || !node.session.running() {
		t.Fatal("provider faults changed node issuance, the Docker engine or its session")
	}
	fixture.requireReady(t, path, operation)
	if leaks := s.leakedCanaries(t); len(leaks) != 0 {
		t.Errorf("credential exposure detected: %v", leaks)
	}
}
