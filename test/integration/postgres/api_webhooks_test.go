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
	stop := startAPIBinary(t, f.ctx, root, directory, []string{
		"CODENAME_INSTALLATION_ID=" + installation.String(), "CODENAME_MANAGEMENT_ADDRESS=" + management,
		"CODENAME_BOOTSTRAP_SOCKET=" + bootstrap, "CODENAME_IDENTITY_KEY_FILE=" + keyFile, "CODENAME_DATABASE_DSN_FILE=" + dsnFile,
		"CODENAME_MANAGEMENT_TLS_TERMINATION=edge", "CODENAME_WEBHOOK_ADDRESS=" + address,
		"CODENAME_GITHUB_INTAKE_SOCKET=" + socket, "CODENAME_GITHUB_WORKER_UID=" + strconv.Itoa(workerUID),
	})
	defer stop()
	f.waitReady(t)
	store, err := postgres.OpenWorker(f.ctx, f.workerDSN, installation, 4, postgres.DefaultLeaseTTL)
	require(t, err)
	defer store.Close()

	key := rand.Text()
	var headReads int
	fakeHead := strings.Repeat("2", 40)
	worker := supply.Webhooks{
		Secret: func(_ context.Context, org, secret ports.ID) (secretvalue.Value, error) {
			if org != f.org || secret != version {
				t.Fatal("webhook selected another tenant or signing secret")
			}
			return secretvalue.New([]byte(key)), nil
		},
		Head: func(_ context.Context, branch supply.GitHubBranch) (supply.PolledHead, error) {
			hook := branch.Hook
			if branch.Organization != f.org || hook.Source != ports.SourceConnectionRef(source) ||
				hook.Ref != "refs/heads/main" || hook.RepositoryID != 13 || hook.InstallationID != 12 {
				t.Fatal("verified head requested outside the approved source")
			}
			headReads++
			return supply.PolledHead{Commit: fakeHead, LookupStartedAt: time.Now().UTC()}, nil
		},
		Admit: func(ctx context.Context, observation ports.GitHubHeadObservation) error {
			return sendWebhookPeer(ctx, shared, workerUID, observation)
		},
	}
	body := `{"ref":"refs/heads/main","after":"` + strings.Repeat("1", 40) + `","repository":{"id":13},"installation":{"id":12}}`
	path := "http://" + address + "/api/v1/hooks/github/" + hook.String()
	delivery := newFixtureID(t)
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
	f.checkConditionalPollIntake(t, admin, source, fakeHead, worker.Admit)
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
	admit func(context.Context, ports.GitHubHeadObservation) error) {
	t.Helper()
	const tag = `"fixture-head"`
	branch := supply.GitHubBranch{Organization: f.org, Hook: domain.GitHubHook{
		Source: ports.SourceConnectionRef(source), Ref: "refs/heads/main", RepositoryID: 13, InstallationID: 12,
	}}
	poll, err := supply.NewGitHubPolls(func(context.Context) ([]supply.GitHubBranch, error) {
		return []supply.GitHubBranch{branch}, nil
	}, func(_ context.Context, _ supply.GitHubBranch, condition string) (supply.PolledHead, error) {
		started := time.Now().UTC()
		if condition == "" {
			return supply.PolledHead{Commit: sha, ETag: tag, LookupStartedAt: started}, nil
		}
		if condition != tag {
			t.Fatalf("폴링 ETag = %q, 기대 %q", condition, tag)
		}
		return supply.PolledHead{ETag: tag, NotModified: true, LookupStartedAt: started}, nil
	}, admit)
	require(t, err)
	readHead := func() time.Time {
		var started time.Time
		var head string
		var transition int64
		require(t, admin.QueryRow(f.ctx, `SELECT lookup_started_at, head_sha, transition_no
FROM codename.trigger_observation_heads WHERE org_id=$1 AND source_id=$2 AND source_ref='refs/heads/main'`,
			f.org.String(), source.String()).Scan(&started, &head, &transition))
		if head != sha || transition != 1 {
			t.Fatalf("같은 SHA의 조건부 조회에서 head나 전이 번호가 바뀜: %s, %d", head, transition)
		}
		return started
	}
	previous := readHead()
	for range 2 {
		require(t, poll(f.ctx))
		started := readHead()
		if !started.After(previous) {
			t.Fatalf("같은 SHA 폴링에서 조회 시작 시각이 전진하지 않음: %v → %v", previous, started)
		}
		previous = started
	}
	t.Log("CH-12: 같은 SHA의 폴링 200 및 304를 웹훅과 같은 IPC로 전달해 조회 시작 시각만 전진")
}

const webhookPeerImage = "docker.io/library/postgres:18.7@sha256:64c8b0d31e4ab6ea665e8426ea406a94bf52de3c05b3a4a8bf713704eefa9328"

func sendWebhookPeer(ctx context.Context, shared string, uid int, observation ports.GitHubHeadObservation) error {
	binary, err := os.Executable()
	if err != nil {
		return err
	}
	args := []string{"run", "--rm", "--network", "none", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "-i",
		"--name", "cn-r4d-intake-" + strings.ToLower(rand.Text()),
		"--user", strconv.Itoa(uid) + ":" + strconv.Itoa(uid), "--group-add", strconv.Itoa(os.Getegid()),
		"--volume", shared + ":/fixture:ro", "--volume", binary + ":/probe:ro",
		"--env", "CN_R4D_API_PEER_UID=" + strconv.Itoa(os.Geteuid()), "--entrypoint", "/probe",
		webhookPeerImage, "-test.run=^TestGitHubWebhookPeer$", "-test.timeout=10s"}
	command := exec.CommandContext(ctx, "docker", args...)
	payload, err := json.Marshal(observation)
	if err != nil {
		return err
	}
	command.Stdin = strings.NewReader(string(payload))
	if output, err := command.CombinedOutput(); err != nil {
		return fmt.Errorf("webhook IPC fixture: %w: %s", err, output)
	}
	return nil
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
	var observation ports.GitHubHeadObservation
	require(t, json.NewDecoder(os.Stdin).Decode(&observation))
	require(t, client.Admit(t.Context(), observation))
}

func (f *apiFixture) sendWebhookProcess(t *testing.T, path, key, body string, delivery work.ID) {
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
	if response.StatusCode != http.StatusAccepted {
		t.Fatalf("public webhook listener returned HTTP %d", response.StatusCode)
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
