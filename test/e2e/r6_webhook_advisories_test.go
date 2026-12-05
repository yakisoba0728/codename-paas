//go:build linux && integration

package e2e

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	clientbootstrap "github.com/codename-dev/codename/internal/client/bootstrap"
	"github.com/codename-dev/codename/internal/cp/bootstrap"
	"github.com/codename-dev/codename/internal/domain/identity"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/clock"
	"github.com/codename-dev/codename/internal/platform/execargv"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/update"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

const r6VerifyDir = "/run/codename/r6-verify"

func (r *r6Installation) configureWebhookWorker(t *testing.T, github map[string]any, mounts []string) []string {
	t.Helper()
	verifierDir := filepath.Join(r.dir, "run", "r6-verify")
	require(t, os.Mkdir(verifierDir, 0o750))
	require(t, os.Chmod(verifierDir, os.ModeSetgid|0o750))
	r.own(workerUID, "run/r6-verify")
	r.write("worker/github-webhook.key", []byte(r.webhookKey), 0o400)
	github["Verifier"] = endpoint{r6VerifyDir + "/verify.sock", os.Geteuid()}
	github["WebhookSecrets"] = []map[string]any{{"Version": r.hookVersion, "File": "/etc/codename/worker/github-webhook.key"}}
	return append(mounts, "-v", verifierDir+":"+r6VerifyDir)
}

func (r *r6Installation) localPublicWebhook(t *testing.T) *bootstrap.API {
	t.Helper()
	// The installed management role stays private. The test runs the same
	// public ingress wiring on a separate TLS listener, with real installation
	// readiness, API role connections, and the worker-owned verifier socket.
	dsn, err := update.ReadFile(filepath.Join(r.dir, "db", "initial", "api.dsn"), 4096)
	require(t, err)
	defer clear(dsn)
	open := func() *postgres.Store {
		store, err := postgres.Open(t.Context(), strings.TrimSpace(string(dsn)), postgres.API, 2)
		require(t, err)
		t.Cleanup(store.Close)
		return store
	}
	store, webhook := open(), open()
	raw, err := update.ReadFile(r.apiEnv["CODENAME_IDENTITY_KEY_FILE"], 32)
	require(t, err)
	key := secretvalue.New(raw)
	clear(raw)
	t.Cleanup(key.Destroy)
	backend, err := postgres.NewIdentityStore(store, r.installation, key)
	require(t, err)
	service, err := identity.New(backend, clock.Real{}, id.Random{}, r.installation, key)
	require(t, err)
	subject, err := model.NewSubject(model.SubjectID(r.installation), model.SubjectHuman)
	require(t, err)
	actor, err := model.NewInstallAction(r.installation, subject, model.InstallBootstrap)
	require(t, err)
	deps := bootstrap.IdentityAPIDependencies(service, backend, actor)
	pair, err := tls.LoadX509KeyPair(r.apiEnv["CODENAME_MANAGEMENT_CERT_FILE"], r.apiEnv["CODENAME_MANAGEMENT_KEY_FILE"])
	require(t, err)
	tlsConfig := &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}
	verifier, err := cpipc.NewWebhookVerifier(cpipc.Endpoint{
		Path: filepath.Join(r.dir, "run/r6-verify/verify.sock"), PeerUID: workerUID,
	})
	require(t, err)
	dir, err := os.MkdirTemp("", "cn-hook-")
	require(t, err)
	t.Cleanup(func() { require(t, os.RemoveAll(dir)) })
	bind := net.JoinHostPort(r.address.String(), "0")
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", bind)
	require(t, err)
	management := listener.Addr().String()
	require(t, listener.Close())
	planDigest := sha256.Sum256([]byte(newUUID(t)))
	planKey := secretvalue.New(planDigest[:])
	clear(planDigest[:])
	t.Cleanup(planKey.Destroy)
	run, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	api, err := bootstrap.StartReleaseAPI(run, bootstrap.APIConfig{
		ManagementAddress: management, ManagementOrigin: "https://" + management, BootstrapSocket: filepath.Join(dir, "admin.sock"),
		AccessProfile: "public", IsolationProfile: "standard", TLSTermination: "local", TLS: tlsConfig,
		WebhookAddress: bind, WebhookTLS: tlsConfig,
	}, deps, bootstrap.ReleaseDependencies{
		Store: store, Identity: backend, Installation: r.installation,
		PlanKey: planKey, CursorKey: sha256.Sum256([]byte(newUUID(t))),
		StepUp: service, Confirmation: service.ConsumeConfirmationInTx,
		GitHubIntake:    cpipc.Endpoint{Path: filepath.Join(dir, "intake.sock"), PeerUID: workerUID},
		GitHubPrincipal: model.SubjectID(r.installation), WebhookStore: webhook, WebhookVerify: postgres.GitHubIngressVerifier(verifier),
	})
	if err != nil {
		t.Fatalf("start isolated public webhook API: %v", err)
	}
	t.Cleanup(func() { cancel(); require(t, api.Wait()) })
	return api
}

func (r *r6Installation) checkWebhookAdvisories(t *testing.T, api *bootstrap.API) {
	t.Helper()
	var hook string
	require(t, r.admin.QueryRow(t.Context(), "SELECT hook_id::text FROM codename.source_hook_index WHERE org_id=$1 AND source_id=$2",
		r.org, r.source).Scan(&hook))
	if hook != r.source.String() {
		t.Fatalf("the new source was indexed with unexpected hook %s", hook)
	}
	path := r.publicWebhookPath(t, api, "main")
	push := func(repository, installation int) string {
		return fmt.Sprintf(`{"ref":"refs/heads/main","after":%q,"repository":{"id":%d},"installation":{"id":%d}}`, r6Commit, repository, installation)
	}
	approved := push(r6Repository, r6Install)
	t.Run("E2E-03-webhook", func(t *testing.T) {
		for _, advisory := range []string{"GHSA-7h26-hg47-p9hx", "GHSA-9x85-7gxq-fcr3"} {
			t.Run(advisory+"/v0.1 런타임", func(t *testing.T) {
				valid, rejected := newUUID(t), newUUID(t)
				before := r.issuance(t)
				engine := r.workload.engineState(t)
				body := approved
				if advisory == "GHSA-7h26-hg47-p9hx" {
					body = `{"zen":"fixture ping"}`
					r.requireWebhookReceipt(t, api, path, valid, "ping", body, false)
					r.expectWebhookProcessed(t, valid, true)
					reply := r.sendWebhook(t, api.WebhookAddress, path, rejected, "push", approved, newUUID(t))
					refused(t, reply, http.StatusForbidden, "E-AUTH-002")
					t.Log("signature from an unrelated key refused before persistence")
				} else {
					r.requireWebhookReceipt(t, api, path, valid, "push", body, false)
					r.expectWebhookProcessed(t, valid, true)
					r.requireWebhookReceipt(t, api, path, valid, "push", body, true)
					replayed := newUUID(t)
					r.requireWebhookReceipt(t, api, path, replayed, "push", body, false)
					r.expectWebhookProcessed(t, replayed, false)
					hidden(t, r.sendWebhook(t, api.WebhookAddress, "/api/v1/hooks/github/"+newUUID(t), newUUID(t), "push", body, r.webhookKey))
					r.requireWebhookReceipt(t, api, path, rejected, "push", push(r6Repository+1, r6Install), false)
					r.expectWebhookProcessed(t, rejected, false)
				}
				var received, releases int
				require(t, r.admin.QueryRow(t.Context(), "SELECT count(*) FROM codename.webhook_deliveries WHERE org_id=$1 AND delivery_id=$2", r.org, valid).Scan(&received))
				require(t, r.admin.QueryRow(t.Context(), "SELECT count(*) FROM codename.operations WHERE org_id=$1 AND authority='github-trigger' AND action='planAppDeploy'", r.org).Scan(&releases))
				reissued, current := r.issuance(t), r.workload.engineState(t)
				if received != 1 || releases != 1 || !maps.Equal(before, reissued) || !slices.Equal(engine, current) {
					t.Fatalf("webhook receipts=%d, triggered releases=%d, issuance or workload changed", received, releases)
				}
				if advisory == "GHSA-7h26-hg47-p9hx" {
					require(t, r.admin.QueryRow(t.Context(), "SELECT count(*) FROM codename.webhook_deliveries WHERE org_id=$1 AND delivery_id=$2", r.org, rejected).Scan(&received))
					if received != 0 {
						t.Fatal("an invalid signature reached the durable inbox")
					}
				}
				hidden(t, r.sendWebhook(t, api.ManagementAddress, path, newUUID(t), "push", approved, r.webhookKey))
				if t.Failed() {
					return
				}
				t.Log(dispatchLine(before, reissued))
				t.Log(effectLine(engine, current, "실제 TLS 웹훅과 Worker 검증 완료, 관리 리스너 수신 0, 승인 Git 배포 1건 유지, 새 발급 및 Docker 효과 0"))
			})
		}
	})
}

func TestWebhookSourceProduct(t *testing.T) {
	r := startR6Installation(t, false)
	r.registerGitSource(t)
	r.startGitWorker(t, true)
	api := r.localPublicWebhook(t)
	path := r.publicWebhookPath(t, api, "main")
	t.Run("SourceOutputParity", func(t *testing.T) {
		r.checkWebhookClientOutputs(t, api.ManagementAddress, path)
	})
	t.Run("SourceEditKeepsWebhookPath", func(t *testing.T) {
		r.requireWebhookReceipt(t, api, path, newUUID(t), "ping", `{"zen":"path before edit"}`, false)
		r.setGitSourceBranch(t, "next", 1)
		if edited := r.publicWebhookPath(t, api, "next"); edited != path {
			t.Fatalf("edited source webhook path = %q, want %q", edited, path)
		}
		delivery := newUUID(t)
		r.requireWebhookReceipt(t, api, path, delivery, "ping", `{"zen":"same path after edit"}`, false)
		r.expectWebhookProcessed(t, delivery, true)
	})
}

func (r *r6Installation) publicWebhookPath(t *testing.T, api *bootstrap.API, branch string) string {
	t.Helper()
	var source server.GitHubSourceSummary
	reply := r.api.send(t, r.api.remote, "https://"+api.ManagementAddress, http.MethodGet,
		r.orgPath+"/sources/"+r.source.String(), r.owner.session, nil, nil)
	decode(t, reply, http.StatusOK, "public source", &source)
	want := "/api/v1/hooks/github/" + r.source.String()
	if source.Uid != server.UID(r.source) || source.ApprovedBranch.Text != branch || source.WebhookPath == nil || *source.WebhookPath != want {
		t.Fatalf("public source must expose its UID-derived webhook path for approved branch %q", branch)
	}
	r.requireWebhookOutputSecretsHidden(t, reply.body)
	return *source.WebhookPath
}

func (r *r6Installation) requireWebhookOutputSecretsHidden(t *testing.T, output []byte) {
	t.Helper()
	if bytes.Contains(output, []byte(r.webhookKey)) || bytes.Contains(output, []byte(r.hookVersion.String())) {
		t.Fatal("source output exposed the webhook secret or its version")
	}
}

func (r *r6Installation) checkWebhookClientOutputs(t *testing.T, address, path string) {
	t.Helper()
	origin := "https://" + address
	ca := filepath.Join(r.dir, "api", "ca.pem")
	for _, format := range []string{"json", "yaml", "table"} {
		t.Run(format, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			env := map[string]string{"CODENAME_SERVER": origin, "CODENAME_CA_FILE": ca, "CODENAME_TOKEN": r.owner.session}
			exit := clientbootstrap.Run(t.Context(), []string{"source", "show", r.source.String(), "--org", r.org, "-o", format},
				clientbootstrap.Options{ConfigDir: t.TempDir(), Stdout: &stdout, Stderr: &stderr, Getenv: func(name string) string { return env[name] }})
			if exit != 0 || !showsWebhookField(stdout.String(), format, path) {
				t.Fatalf("source show (%s) did not return the published path, exit %d", format, exit)
			}
			r.requireWebhookOutputSecretsHidden(t, stdout.Bytes())
			r.requireWebhookOutputSecretsHidden(t, stderr.Bytes())
		})
	}
	t.Run("MCP", func(t *testing.T) {
		body := map[string]any{"kind": "ai", "scopes": []string{"sources:read"}, "toolsets": []string{"read"},
			"ipAllowlist": []string{"127.0.0.0/8"}}
		headers := idempotent()
		headers["Codename-Step-Up"] = r.stepUp(t, "createToken", work.ID{}, requestDigest(t, body))
		var issued struct {
			Token string `json:"token"`
		}
		decode(t, r.api.call(t, http.MethodPost, r.orgPath+"/tokens", r.owner.session, body, headers),
			http.StatusCreated, "source MCP credential", &issued)
		r.canary("source MCP credential", []byte(issued.Token))
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		command, err := execargv.ProductFixtureReadOnlyMCP(ctx, r.binary("codename"), []string{
			"CODENAME_SERVER=" + origin, "CODENAME_CA_FILE=" + ca, "CODENAME_TOKEN=" + issued.Token, "XDG_CONFIG_HOME=" + t.TempDir(),
		})
		require(t, err)
		session, err := mcp.NewClient(&mcp.Implementation{Name: "webhook-product", Version: "1"}, nil).
			Connect(ctx, &mcp.CommandTransport{Command: command}, nil)
		require(t, err)
		defer func() { require(t, session.Close()) }()
		result, err := session.CallTool(ctx, &mcp.CallToolParams{
			Name: "source_show", Arguments: map[string]string{"orgId": r.org, "sourceId": r.source.String()},
		})
		require(t, err)
		output, err := json.Marshal(result)
		require(t, err)
		r.requireWebhookOutputSecretsHidden(t, output)
		structured, err := json.Marshal(result.StructuredContent)
		require(t, err)
		var source server.GitHubSourceSummary
		require(t, json.Unmarshal(structured, &source))
		if result.IsError || source.Uid != server.UID(r.source) || source.WebhookPath == nil || *source.WebhookPath != path {
			t.Fatal("MCP source_show did not return the published path")
		}
	})
}

func showsWebhookField(output, format, path string) bool {
	if format == "json" {
		var source server.GitHubSourceSummary
		return json.Unmarshal([]byte(output), &source) == nil && source.WebhookPath != nil && *source.WebhookPath == path
	}
	for line := range strings.SplitSeq(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && strings.TrimSuffix(fields[0], ":") == "webhookPath" && fields[1] == path {
			return true
		}
	}
	return false
}

func (r *r6Installation) requireWebhookReceipt(t *testing.T, api *bootstrap.API, path, delivery, event, body string, duplicate bool) {
	t.Helper()
	var accepted server.WebhookAccepted
	decode(t, r.sendWebhook(t, api.WebhookAddress, path, delivery, event, body, r.webhookKey), http.StatusAccepted, "webhook receipt", &accepted)
	if accepted.Deduplicated != duplicate {
		t.Errorf("webhook duplicate=%t, want %t", accepted.Deduplicated, duplicate)
	}
	t.Logf("webhook event %s accepted with duplicate=%t", event, accepted.Deduplicated)
}

func (r *r6Installation) sendWebhook(t *testing.T, address, path, delivery, event, body, key string) apiReply {
	t.Helper()
	mac := hmac.New(sha256.New, []byte(key))
	_, _ = mac.Write([]byte(body))
	return r.api.send(t, r.api.remote, "https://"+address, http.MethodPost, path, "", []byte(body), map[string]string{
		"X-GitHub-Event": event, "X-GitHub-Delivery": delivery, "X-Hub-Signature-256": "sha256=" + hex.EncodeToString(mac.Sum(nil)),
	})
}

func (r *r6Installation) expectWebhookProcessed(t *testing.T, delivery string, want bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	poll := time.NewTicker(100 * time.Millisecond)
	defer poll.Stop()
	for {
		var found, verified bool
		require(t, r.admin.QueryRow(ctx, `SELECT EXISTS (SELECT FROM codename.webhook_deliveries WHERE org_id=$1 AND delivery_id=$2 AND processed_at IS NOT NULL),
EXISTS (SELECT FROM codename.webhook_deliveries WHERE org_id=$1 AND delivery_id=$2 AND verified)`, r.org, delivery).Scan(&found, &verified))
		if found {
			if verified != want {
				t.Fatalf("worker verified=%t, want %t", verified, want)
			}
			t.Logf("shipped worker persisted verified=%t", verified)
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal("webhook delivery did not reach a terminal worker decision")
		case <-poll.C:
		}
	}
}
