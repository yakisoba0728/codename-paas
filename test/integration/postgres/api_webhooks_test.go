//go:build integration

package postgres_test

import (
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
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/cp/worker/supply"
	domain "github.com/codename-dev/codename/internal/domain/supply"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
	"github.com/jackc/pgx/v5"
)

func (f *apiFixture) checkWebhookProcess(t *testing.T, admin *pgx.Conn, installation work.ID, root, directory, management, bootstrap, keyFile, dsnFile string) {
	t.Helper()
	hook, source, version := f.seedWebhookProcess(t, admin, installation)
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
	stop := startAPIBinary(t, f.ctx, root, directory, []string{
		"CODENAME_INSTALLATION_ID=" + installation.String(), "CODENAME_MANAGEMENT_ADDRESS=" + management,
		"CODENAME_BOOTSTRAP_SOCKET=" + bootstrap, "CODENAME_IDENTITY_KEY_FILE=" + keyFile, "CODENAME_DATABASE_DSN_FILE=" + dsnFile,
		"CODENAME_MANAGEMENT_TLS_TERMINATION=edge", "CODENAME_WEBHOOK_ADDRESS=" + address,
		"CODENAME_GITHUB_INTAKE_SOCKET=" + socket, "CODENAME_GITHUB_WORKER_UID=" + strconv.Itoa(workerUID),
		"CODENAME_GITHUB_VERIFY_SOCKET=" + verifier,
	})
	defer stop()
	f.waitReady(t)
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
	path := "http://" + address + "/api/v1/hooks/github/" + hook.String()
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
	t.Log("public webhook API process: signed delivery, head lookup, worker IPC, one build admission and zero replay admissions verified")

	pending, err := (&net.Dialer{Timeout: time.Second}).DialContext(f.ctx, "tcp", address)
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
	stop()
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

const webhookPeerImage = "docker.io/library/postgres:18.7@sha256:64c8b0d31e4ab6ea665e8426ea406a94bf52de3c05b3a4a8bf713704eefa9328"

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
	binary, err := os.Executable()
	if err != nil {
		return err
	}
	args := []string{"run", "--rm", "--network", "none", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "-i",
		"--name", "cn-r4d-intake-" + strings.ToLower(rand.Text()),
		"--user", strconv.Itoa(p.uid) + ":" + strconv.Itoa(p.uid), "--group-add", strconv.Itoa(os.Getegid()),
		"--volume", p.shared + ":/fixture:ro", "--volume", binary + ":/probe:ro",
		"--env", "CN_R4D_API_PEER_UID=" + strconv.Itoa(os.Geteuid()), "--entrypoint", "/probe",
		webhookPeerImage, "-test.run=^TestGitHubWebhookPeer$", "-test.timeout=10s"}
	command := exec.CommandContext(ctx, "docker", args...)
	payload, err := json.Marshal(request)
	if err != nil {
		return err
	}
	command.Stdin = strings.NewReader(string(payload))
	output, err := command.CombinedOutput()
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
	require(t, response.Body.Close())
	if response.StatusCode != status {
		t.Fatalf("public webhook listener returned HTTP %d, want %d", response.StatusCode, status)
	}
}

func (f *apiFixture) seedWebhookProcess(t *testing.T, admin *pgx.Conn, installation work.ID) (work.ID, work.ID, work.ID) {
	t.Helper()
	hook, source, version := newFixtureID(t), newFixtureID(t), newFixtureID(t)
	keyRef, hookRef, keyVersion := newFixtureID(t).String(), newFixtureID(t).String(), newFixtureID(t).String()
	org := f.org.String()
	for _, item := range []struct {
		query string
		args  []any
	}{
		{"UPDATE codename.installations SET access_profile='public', management_origin='https://management.example.test', issuance_locked=false WHERE id=$1", []any{installation.String()}},
		{"INSERT INTO codename.secret_refs (org_id,id,secret_key,delivery_mode) VALUES ($1,$2,'GITHUB_APP_KEY','file'),($1,$3,'GITHUB_HOOK','file')", []any{org, keyRef, hookRef}},
		{"INSERT INTO codename.secret_versions (org_id,id,secret_id,version_no,purpose) VALUES ($1,$2,$3,1,'source-key'),($1,$4,$5,1,'webhook')", []any{org, keyVersion, keyRef, version.String(), hookRef}},
		{`INSERT INTO codename.source_connections (org_id,id,name,github_app_id,github_installation_id,repository_id,approved_branch,private_key_version_id,webhook_secret_version_id)
VALUES ($1,$2,'release-webhook','11','12','13','main',$3,$4)`, []any{org, source.String(), keyVersion, version.String()}},
		{"INSERT INTO codename.source_hook_index (hook_id,org_id,source_id) VALUES ($1,$2,$3)", []any{hook.String(), org, source.String()}},
		{"UPDATE codename.applications SET source_id=$1 WHERE org_id=$2 AND name='scoped-ci'", []any{source.String(), org}},
	} {
		_, err := admin.Exec(f.ctx, item.query, item.args...)
		require(t, err)
	}
	return hook, source, version
}
