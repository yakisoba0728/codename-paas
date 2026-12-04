//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	clientboot "github.com/codename-dev/codename/internal/client/bootstrap"
	"github.com/codename-dev/codename/internal/client/cli"
	restclient "github.com/codename-dev/codename/internal/client/rest"
	"github.com/codename-dev/codename/internal/cp/worker/supply"
	"github.com/codename-dev/codename/internal/domain/identity"
	domain "github.com/codename-dev/codename/internal/domain/supply"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/execargv"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
	"github.com/codename-dev/codename/internal/transport/egress"
	"github.com/jackc/pgx/v5"
)

func (f *apiFixture) checkWebhookProcess(t *testing.T, admin *pgx.Conn, installation work.ID, root, directory, management, bootstrap, keyFile, dsnFile string) {
	t.Helper()
	privateKey, version := f.seedWebhookProcess(t, admin, installation, "https://"+management)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require(t, err)
	address := listener.Addr().String()
	require(t, listener.Close())
	shared, err := os.MkdirTemp("", "cn-r4d-peer-")
	require(t, err)
	t.Cleanup(func() { require(t, os.RemoveAll(shared)) })
	require(t, os.Chmod(shared, 0o755))
	socketDir := filepath.Join(shared, "socket")
	require(t, os.Mkdir(socketDir, 0o750))
	require(t, os.Chmod(socketDir, os.ModeSetgid|0o750))
	socket := filepath.Join(socketDir, "github-intake.sock")
	workerUID := 21001
	if os.Geteuid() == workerUID {
		workerUID++
	}
	key := rand.Text()
	verifier := startWebhookVerifyPeer(t, workerUID, f.org, version, key)
	apiEnv := []string{
		"CODENAME_INSTALLATION_ID=" + installation.String(), "CODENAME_MANAGEMENT_ADDRESS=" + management,
		"CODENAME_BOOTSTRAP_SOCKET=" + bootstrap, "CODENAME_IDENTITY_KEY_FILE=" + keyFile, "CODENAME_DATABASE_DSN_FILE=" + dsnFile,
		"CODENAME_MANAGEMENT_TLS_TERMINATION=edge",
	}
	binary := buildServer(t, f.ctx, root, directory)
	_, stop := launchRoleBinary(t, f.ctx, binary, "api", append(apiEnv,
		"CODENAME_WEBHOOK_ADDRESS="+address,
		"CODENAME_GITHUB_INTAKE_SOCKET="+socket, "CODENAME_GITHUB_WORKER_UID="+strconv.Itoa(workerUID),
		"CODENAME_GITHUB_VERIFY_SOCKET="+verifier,
	))
	f.waitReady(t)
	sourceAPI := f.webhookSourceSession(t, admin)
	input := server.GitHubSourcePlan{Name: "release-webhook", AppId: "11", InstallationId: "12", RepositoryId: "13",
		ApprovedBranch: "main", PrivateKeyRef: server.UID(privateKey), WebhookSecretRef: server.UID(version)}
	create := sourceAPI.plan(t, sourceAPI.orgPath+"/sources/github/plan", input)
	sourceAPI.apply(t, create, map[string]string{}, "")
	source := work.ID(create.Spec.SubjectRef.Uid)
	assertFixtureHookIndex(t, f.ctx, admin, f.org, source, input.ApprovedBranch)
	_, err = admin.Exec(f.ctx, "UPDATE codename.applications SET source_id=$1 WHERE org_id=$2 AND name='scoped-ci'", source, f.org)
	require(t, err)
	hookPath := sourceAPI.checkWebhookSourceReads(t, source, "/api/v1/hooks/github/"+source.String(), key, privateKey.String(), version.String())
	store, err := postgres.OpenWorker(f.ctx, f.workerDSN, installation, 4, postgres.DefaultLeaseTTL)
	require(t, err)
	defer store.Close()

	var headReads int
	fakeHead := strings.Repeat("2", 40)
	intake := webhookProcessPeer{shared: shared, uid: workerUID}
	worker := supply.Webhooks{
		Secret: func(_ context.Context, org, secret ports.ID) (secretvalue.Value, error) {
			if org != f.org || secret != version {
				t.Fatal("webhook selected another tenant or signing secret")
			}
			return secretvalue.New([]byte(key)), nil
		},
		Lookup: supply.GitHubLookup{Intake: intake, Poll: func(_ context.Context, branch supply.GitHubBranch, _ string) (supply.PolledHead, error) {
			hook := branch.Hook
			if branch.Organization != f.org || hook.Source != ports.SourceConnectionRef(source) ||
				hook.Ref != "refs/heads/main" || hook.RepositoryID != 13 || hook.InstallationID != 12 {
				t.Fatal("verified head requested outside the approved source")
			}
			headReads++
			return supply.PolledHead{Commit: fakeHead}, nil
		}},
	}
	body := `{"ref":"refs/heads/main","after":"` + strings.Repeat("1", 40) + `","repository":{"id":13},"installation":{"id":12}}`
	path := "http://" + address + hookPath
	f.sendWebhookStatus(t, "http://"+address+strings.Replace(hookPath, source.String(), newFixtureID(t).String(), 1), key, body, newFixtureID(t), http.StatusNotFound)
	delivery := newFixtureID(t)
	forged := newFixtureID(t)
	f.sendWebhookStatus(t, path, "wrong-signing-key", strings.Repeat("a", 1<<20), forged, http.StatusForbidden)
	var stored bool
	require(t, admin.QueryRow(f.ctx, "SELECT EXISTS (SELECT FROM codename.webhook_deliveries WHERE org_id=$1 AND delivery_id=$2)",
		f.org.String(), forged.String()).Scan(&stored))
	if stored {
		t.Fatal("forged 1 MiB webhook was inserted")
	}
	f.sendWebhookProcess(t, path, key, body, delivery)
	require(t, store.ProcessGitHubBatches(f.ctx, postgres.VerifyGitHubDelivery(worker.Verify)))
	f.sendWebhookProcess(t, path, key, body, delivery)
	f.sendWebhookProcess(t, path, key, body, newFixtureID(t))
	require(t, store.ProcessGitHubBatches(f.ctx, postgres.VerifyGitHubDelivery(worker.Verify)))
	var builds, releases int
	var observed string
	require(t, admin.QueryRow(f.ctx, `SELECT count(*), min(g.observed_sha), count(o.release_id)
FROM codename.operations o JOIN codename.trigger_observations g ON o.org_id=g.org_id AND o.trigger_ref=g.id
WHERE o.org_id=$1 AND g.source_id=$2`, f.org.String(), source.String()).Scan(&builds, &observed, &releases))
	if headReads != 1 || builds != 1 || observed != fakeHead || releases != 0 {
		t.Fatal("webhook replay changed the approved head or accepted build count")
	}
	f.checkConditionalPollIntake(t, admin, source, fakeHead, intake)
	assertFixtureWebhookDelivery(t, f.ctx, admin, f.org, source, delivery)
	input.BaseGeneration, input.ApprovedBranch = 1, "next"
	sourceAPI.apply(t, sourceAPI.plan(t, sourceAPI.orgPath+"/sources/github/plan", input), map[string]string{}, "")
	assertFixtureHookIndex(t, f.ctx, admin, f.org, source, input.ApprovedBranch)
	updated := sourceAPI.checkWebhookSourceReads(t, source, hookPath, key, privateKey.String(), version.String())
	afterEdit := newFixtureID(t)
	f.sendWebhookProcess(t, "http://"+address+updated, key, strings.Replace(body, "refs/heads/main", "refs/heads/next", 1), afterEdit)
	assertFixtureWebhookDelivery(t, f.ctx, admin, f.org, source, afterEdit)
	t.Run("SourceOutputParity", func(t *testing.T) {
		sourceAPI.checkWebhookSourceOutputs(t, source, hookPath, key, privateKey.String(), version.String())
	})
	t.Log("public webhook API process: signed delivery, head lookup, worker IPC, one build admission and zero replay admissions verified")

	endpoint, err := netip.ParseAddrPort(address)
	require(t, err)
	pending, err := egress.DialFixtureLoopback(f.ctx, endpoint)
	require(t, err)
	defer func() { _ = pending.Close() }()
	_, err = io.WriteString(pending, "GET / HTTP/1.1\r\n")
	require(t, err)
	// A response on a subsequent connection confirms the listener accepted pending.
	probe, err := http.NewRequestWithContext(f.ctx, http.MethodGet, path, nil)
	require(t, err)
	response, err := f.management.Do(probe)
	require(t, err)
	require(t, response.Body.Close())
	assertWebhookSecretsHidden(t, stop(exitDrained), key, privateKey.String(), version.String())

	withoutHooks := startAPIBinary(t, f.ctx, root, directory, apiEnv)
	defer withoutHooks()
	f.waitReady(t)
	sourceAPI.checkWebhookSourceReads(t, source, "", key, privateKey.String(), version.String())
}

func (f *apiFixture) checkConditionalPollIntake(t *testing.T, admin *pgx.Conn, source work.ID, sha string,
	intake supply.GitHubLookupIntake) {
	t.Helper()
	const tag = `"fixture-head"`
	branch := supply.GitHubBranch{Organization: f.org, Hook: domain.GitHubHook{
		Source: ports.SourceConnectionRef(source), Ref: "refs/heads/main", RepositoryID: 13, InstallationID: 12,
	}}
	poll, err := supply.NewGitHubPolls(func(context.Context) ([]supply.GitHubBranch, error) {
		return []supply.GitHubBranch{branch}, nil
	}, supply.GitHubLookup{Intake: intake, Poll: func(_ context.Context, _ supply.GitHubBranch, condition string) (supply.PolledHead, error) {
		if condition == "" {
			return supply.PolledHead{Commit: sha, ETag: tag}, nil
		}
		if condition != tag {
			t.Fatalf("폴링 ETag = %q, 기대 %q", condition, tag)
		}
		return supply.PolledHead{ETag: tag, NotModified: true}, nil
	}})
	require(t, err)
	for i := range 2 {
		require(t, poll(f.ctx))
		var fence, transition int64
		var head, etag string
		require(t, admin.QueryRow(f.ctx, `SELECT lookup_fence_no, accepted_etag, head_sha, transition_no
FROM codename.trigger_observation_heads WHERE org_id=$1 AND source_id=$2 AND source_ref='refs/heads/main'`,
			f.org.String(), source.String()).Scan(&fence, &etag, &head, &transition))
		if head != sha || transition != 1 || fence != int64(i+2) || etag != tag {
			t.Fatalf("동일 SHA의 200/304에서 head=%s 전이=%d 펜스=%d ETag=%q", head, transition, fence, etag)
		}
	}
	t.Log("CH-12: 웹훅 및 폴링이 조회 펜스를 공유하고 200 및 304에서 같은 SHA 전이를 유지함")
}

type webhookProcessPeer struct {
	shared string
	uid    int
}

type webhookPeerRequest struct {
	Begin    *ports.GitHubLookupKey
	Complete *ports.GitHubHeadObservation
}

func (p webhookProcessPeer) Begin(ctx context.Context, key ports.GitHubLookupKey) (ports.GitHubLookupFence, error) {
	var fence ports.GitHubLookupFence
	err := p.call(ctx, webhookPeerRequest{Begin: &key}, &fence)
	return fence, err
}

func (p webhookProcessPeer) Complete(ctx context.Context, head ports.GitHubHeadObservation) (ports.GitHubLookupResult, error) {
	var result ports.GitHubLookupResult
	err := p.call(ctx, webhookPeerRequest{Complete: &head}, &result)
	return result, err
}

func (p webhookProcessPeer) call(ctx context.Context, request webhookPeerRequest, response any) error {
	payload, err := json.Marshal(request)
	if err != nil {
		return err
	}
	output, err := execargv.RunFixtureWebhookPeer(ctx, p.shared, p.uid, payload)
	if err != nil {
		return fmt.Errorf("webhook IPC fixture: %w: %s", err, output)
	}
	_, reply, ok := strings.Cut(string(output), "lookup-reply:")
	if !ok {
		return fmt.Errorf("webhook IPC fixture emitted no response: %s", output)
	}
	line, _, _ := strings.Cut(reply, "\n")
	return json.Unmarshal([]byte(line), response)
}

func TestGitHubWebhookPeer(t *testing.T) {
	peer := os.Getenv("CN_R4D_API_PEER_UID")
	if peer == "" {
		t.Skip("cross-UID webhook fixture")
	}
	uid, err := strconv.ParseUint(peer, 10, 32)
	require(t, err)
	client, err := cpipc.NewGitHubIntakeClient(cpipc.Endpoint{Path: "/fixture/socket/github-intake.sock", PeerUID: uint32(uid)})
	require(t, err)
	var request webhookPeerRequest
	require(t, json.NewDecoder(os.Stdin).Decode(&request))
	var reply any
	if request.Begin != nil {
		reply, err = client.Begin(t.Context(), *request.Begin)
	} else {
		reply, err = client.Complete(t.Context(), *request.Complete)
	}
	require(t, err)
	data, err := json.Marshal(reply)
	require(t, err)
	fmt.Printf("lookup-reply:%s\n", data)
}

func (f *apiFixture) sendWebhookProcess(t *testing.T, path, key, body string, delivery work.ID) {
	t.Helper()
	f.sendWebhookStatus(t, path, key, body, delivery, http.StatusAccepted)
}

func (f *apiFixture) sendWebhookStatus(t *testing.T, path, key, body string, delivery work.ID, status int) {
	t.Helper()
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte(body))
	request, err := http.NewRequestWithContext(f.ctx, http.MethodPost, path, strings.NewReader(body))
	require(t, err)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-GitHub-Event", "push")
	request.Header.Set("X-GitHub-Delivery", delivery.String())
	request.Header.Set("X-Hub-Signature-256", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	response, err := f.management.Do(request)
	require(t, err)
	defer response.Body.Close()
	if response.StatusCode != status {
		t.Fatalf("public webhook listener returned HTTP %d, want %d", response.StatusCode, status)
	}
	if status == http.StatusNotFound {
		var problem server.Problem
		require(t, json.NewDecoder(response.Body).Decode(&problem))
		if problem.Code != "E-RES-001" {
			t.Fatalf("unknown hook returned %s", problem.Code)
		}
	}
}

func (f *apiFixture) webhookSourceSession(t *testing.T, admin *pgx.Conn) supplyFixture {
	t.Helper()
	_, err := admin.Exec(f.ctx, "UPDATE codename.users SET last_totp_step=NULL WHERE id=$1", f.subject)
	require(t, err)
	var challenge server.MFAChallenge
	var issued server.SessionIssued
	f.call(t, false, "POST", "/api/v1/auth/login", "", map[string]string{"account": apiAccount, "password": f.password}, 200, &challenge)
	step := time.Now().Unix() / 30
	f.call(t, false, "POST", "/api/v1/auth/login/verify", "", map[string]string{
		"challengeToken": challenge.ChallengeToken, "totp": f.code(step),
	}, 200, &issued)
	fixture := supplyFixture{apiFixture: *f, admin: admin, orgPath: "/api/v1/organizations/" + f.org.String(),
		bearer: issued.SessionToken, clock: &testClock{}}
	fixture.step = step
	return fixture
}

func (f *apiFixture) seedWebhookProcess(t *testing.T, admin *pgx.Conn, installation work.ID, origin string) (work.ID, work.ID) {
	t.Helper()
	_, err := admin.Exec(f.ctx, "UPDATE codename.installations SET access_profile='public', management_origin=$2, issuance_locked=false WHERE id=$1", installation, origin)
	require(t, err)
	fixture := supplyFixture{apiFixture: *f, admin: admin}
	return fixture.seedSupplyVersion(t, "GITHUB_APP_KEY", "source-key"), fixture.seedSupplyVersion(t, "GITHUB_HOOK", "webhook")
}

func assertFixtureWebhookDelivery(t *testing.T, ctx context.Context, admin *pgx.Conn, org, source, delivery work.ID) {
	t.Helper()
	var count int
	require(t, admin.QueryRow(ctx, `SELECT count(*) FROM codename.webhook_deliveries
WHERE org_id=$1 AND source_id=$2 AND delivery_id=$3`, org, source, delivery).Scan(&count))
	if count != 1 {
		t.Fatalf("delivery count for the approved organization and source = %d, want 1", count)
	}
}

func (f *supplyFixture) checkWebhookSourceOutputs(t *testing.T, source work.ID, path string, secrets ...string) {
	t.Helper()
	for _, format := range []string{"json", "yaml", "table"} {
		t.Run("CLI/"+format, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			args := []string{"source", "show", source.String(), "--org", f.org.String(), "-o", format}
			options := f.cliOptions(f.bearer, strings.NewReader(""), &stdout, &stderr)
			if exit := cli.Run(f.ctx, args, options); exit != 0 || !strings.Contains(stdout.String(), path) {
				t.Fatalf("source show (%s) did not return the published path, exit %d", format, exit)
			}
			assertWebhookSecretsHidden(t, stdout.String()+stderr.String(), secrets...)
		})
	}
	t.Run("MCP", func(t *testing.T) {
		sets := []string{"config", "read"}
		scope := model.ScopeRef{OrganizationID: f.org}
		token := f.issueSupplyCredential(t, identity.TokenSpec{Scope: scope}, map[string]any{
			"kind": "ai", "scopes": []string{"sources:read"}, "toolsets": sets, "ipAllowlist": []string{"127.0.0.0/8"},
		})
		var spec []byte
		options := clientboot.Options{ConfigDir: t.TempDir(), Getenv: func(name string) string {
			return map[string]string{"CODENAME_SERVER": strings.Replace(f.origin, "http:", "https:", 1), "CODENAME_TOKEN": token}[name]
		}, MCP: func(_ context.Context, embedded io.Reader, _ *restclient.Client, _ []string) error {
			var err error
			spec, err = io.ReadAll(embedded)
			return err
		}}
		if exit := clientboot.Run(f.ctx, []string{"mcp", "serve"}, options); exit != 0 || len(spec) == 0 {
			t.Fatalf("MCP bootstrap did not load its embedded schema, exit %d", exit)
		}
		probe := surfaces{hierarchyFixture: &hierarchyFixture{apiFixture: &f.apiFixture}, spec: spec}
		session := probe.mcp(t, token, sets)
		for _, tc := range []struct {
			tool string
			args map[string]any
		}{
			{"source_show", map[string]any{"orgId": f.org.String(), "sourceId": source.String()}},
			{"source_list", map[string]any{"orgId": f.org.String()}},
		} {
			reply := session.rpc("tools/call", map[string]any{"name": tc.tool, "arguments": tc.args})
			assertWebhookSecretsHidden(t, string(reply.Result.StructuredContent)+string(reply.Result.Content), secrets...)
			if reply.Error != nil || reply.Result.IsError || !bytes.Contains(reply.Result.StructuredContent, []byte(path)) {
				t.Fatalf("%s did not return the published path through the embedded schema", tc.tool)
			}
		}
	})
}
