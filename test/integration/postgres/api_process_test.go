//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/domain/identity"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/clock"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

const apiAccount = "administrator@example.test"

type apiFixture struct {
	ctx                          context.Context
	local, management            *http.Client
	origin, setupToken, password string
	workerDSN, migratorDSN       string
	subject, org                 work.ID
	totpKey                      []byte
	step                         int64
	recoveryCode                 string
}

func newFixtureID(t *testing.T) work.ID {
	t.Helper()
	value, err := (id.Random{}).New()
	require(t, err)
	return value
}

func testAPIProcess(t *testing.T, ctx context.Context, admin *pgx.Conn, root string, dsns map[string]string, withBackups bool) {
	testAPIProcessWith(t, ctx, admin, root, dsns, withBackups, nil)
}

func testAPIProcessWith(t *testing.T, ctx context.Context, admin *pgx.Conn, root string, dsns map[string]string, withBackups bool,
	check func(*apiFixture, work.ID, work.ID, []byte)) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require(t, err)
	address := listener.Addr().String()
	require(t, listener.Close())
	management := &http.Transport{DisableKeepAlives: true}
	defer management.CloseIdleConnections()
	fixture := apiFixture{
		ctx: ctx, origin: "http://" + address, management: &http.Client{Transport: management, Timeout: 5 * time.Second}, password: rand.Text(),
		workerDSN: dsns["worker"],
	}
	if withBackups {
		fixture.migratorDSN = dsns["migrator"]
	}
	installation, otherOrg := newFixtureID(t), newFixtureID(t)
	_, err = admin.Exec(ctx, `INSERT INTO codename.installations(id, access_profile, isolation_profile, management_origin)
VALUES ($1,'local','standard',$2)`, installation.String(), fixture.origin)
	require(t, err)
	_, err = admin.Exec(ctx, `INSERT INTO codename.organizations(id,installation_id,name) VALUES($1,$2,'unrelated')`,
		otherOrg.String(), installation.String())
	require(t, err)

	key := make([]byte, 32)
	rand.Read(key)
	defer clear(key)
	fixture.setupToken = provisionSetup(t, ctx, dsns["recovery"], installation, key)
	workDir := t.TempDir()
	socket := filepath.Join(workDir, "bootstrap.sock")
	keyFile, dsnFile := filepath.Join(workDir, "key"), filepath.Join(workDir, "dsn")
	require(t, os.Chmod(workDir, 0o700))
	require(t, os.WriteFile(keyFile, key, 0o600))
	require(t, os.WriteFile(dsnFile, []byte(dsns["api"]), 0o600))

	dialer := net.Dialer{}
	local := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return dialer.DialContext(ctx, "unix", socket)
	}}
	defer local.CloseIdleConnections()
	fixture.local = &http.Client{Transport: local, Timeout: 3 * time.Second}
	t.Cleanup(fixture.management.CloseIdleConnections)

	launch := prepareAPIBinary(t, ctx, root, workDir, []string{
		"CODENAME_INSTALLATION_ID=" + installation.String(),
		"CODENAME_MANAGEMENT_ADDRESS=" + address,
		"CODENAME_BOOTSTRAP_SOCKET=" + socket,
		"CODENAME_IDENTITY_KEY_FILE=" + keyFile,
		"CODENAME_DATABASE_DSN_FILE=" + dsnFile,
	})
	stop := launch(t)
	defer stop(exitDrained)

	fixture.waitReady(t)
	fixture.bootstrap(t)
	require(t, admin.QueryRow(ctx, "SELECT org_id::text FROM codename.installation_owners WHERE installation_id=$1", installation.String()).
		Scan((*stringID)(&fixture.org)))
	if check != nil {
		check(&fixture, installation, otherOrg, key)
		return
	}
	token := fixture.verifySessions(t, admin, otherOrg, dsns, installation, key)
	stop(exitDrained)
	if !withBackups {
		t.Run("AuthenticationSummaryLifecycle", func(t *testing.T) {
			fixture.checkAuthenticationSummaryLifecycle(t, admin, installation, token, launch)
		})
	}
	t.Run("Webhook", func(t *testing.T) {
		fixture.checkWebhookProcess(t, admin, installation, root, workDir, address, socket, keyFile, dsnFile)
	})
}

type stringID work.ID

func (id *stringID) Scan(value any) error {
	text, ok := value.(string)
	if !ok {
		return fmt.Errorf("expected UUID text")
	}
	parsed, err := work.ParseID(text)
	*id = stringID(parsed)
	return err
}

func provisionSetup(t *testing.T, ctx context.Context, dsn string, installation work.ID, data []byte) string {
	t.Helper()
	store, err := postgres.Open(ctx, dsn, postgres.Recovery, 1)
	require(t, err)
	defer store.Close()
	key := secretvalue.New(data)
	defer key.Destroy()
	rows, err := postgres.NewIdentityStore(store, installation, key)
	require(t, err)
	service, err := identity.New(rows, clock.Real{}, id.Random{}, installation, key)
	require(t, err)
	subject, err := model.NewSubject(model.SubjectID(installation), model.SubjectHuman)
	require(t, err)
	operator, err := model.NewInstallAction(installation, subject, model.InstallBootstrap)
	require(t, err)
	value, err := service.IssueBootstrapToken(ports.WithRequestID(ctx, model.RequestID(newFixtureID(t))), operator)
	require(t, err)
	defer value.Destroy()
	var token string
	require(t, value.Reveal(func(raw []byte) error { token = string(raw); return nil }))
	return token
}

func startAPIBinary(t *testing.T, ctx context.Context, root, directory string, env []string) func() {
	t.Helper()
	stop := prepareAPIBinary(t, ctx, root, directory, env)(t)
	return func() { stop(exitDrained) }
}

// apiExit is how a test ends the API process and what it expects of the exit.
type apiExit int

const (
	exitDrained apiExit = iota // SIGTERM and a clean exit
	exitKilled                 // SIGKILL
	exitForced                 // SIGTERM while a request outlasts the shutdown deadline
)

func prepareAPIBinary(t *testing.T, ctx context.Context, root, directory string, env []string) func(*testing.T) func(apiExit) string {
	t.Helper()
	binary := filepath.Join(directory, "codename-server")
	goBinary, err := exec.LookPath("go")
	require(t, err)
	arguments := []string{"build", "-o", binary}
	if coverdir := os.Getenv("CN_TEST_API_COVERDIR"); coverdir != "" {
		arguments = append(arguments, "-cover", "-covermode=atomic", "-coverpkg=./cmd/codename-server,./internal/adapters/postgres")
		env = append(env, "GOCOVERDIR="+coverdir)
	}
	arguments = append(arguments, "./cmd/codename-server")
	build := exec.CommandContext(ctx, goBinary, arguments...)
	build.Dir = root
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("API binary build failed: %s", output)
	}
	return func(t *testing.T) func(apiExit) string {
		t.Helper()
		return runAPIBinary(t, ctx, binary, env)
	}
}

func runAPIBinary(t *testing.T, ctx context.Context, binary string, env []string) func(apiExit) string {
	t.Helper()
	proc := exec.CommandContext(ctx, binary, "--role", "api")
	for _, value := range os.Environ() {
		if !strings.HasPrefix(value, "CODENAME_") {
			proc.Env = append(proc.Env, value)
		}
	}
	proc.Env = append(proc.Env, env...)
	var logs bytes.Buffer
	proc.Stderr = &logs
	require(t, proc.Start())
	var once sync.Once
	stop := func(exit apiExit) string {
		t.Helper()
		once.Do(func() {
			if exit == exitKilled {
				err := proc.Process.Kill()
				exit := proc.Wait()
				require(t, err)
				if exit == nil {
					t.Fatal("API exited without the kill signal")
				}
				return
			}
			_ = proc.Process.Signal(syscall.SIGTERM)
			err := proc.Wait()
			stderr := logs.String()
			tail := stderr[max(0, len(stderr)-4096):]
			if exit == exitForced {
				var status *exec.ExitError
				if !errors.As(err, &status) || status.ExitCode() <= 0 {
					t.Errorf("API process did not fail its forced close: %v\nstderr tail:\n%s", err, tail)
				}
				return
			}
			if err != nil {
				t.Errorf("API process failed: %v\nstderr tail:\n%s", err, tail)
			}
			if !strings.Contains(stderr, `"phase":"started"`) || !strings.Contains(stderr, `"phase":"stopped"`) {
				t.Errorf("API process did not record its lifecycle\nstderr tail:\n%s", tail)
			}
		})
		return logs.String()
	}
	t.Cleanup(func() { stop(exitDrained) })
	return stop
}

func (f *apiFixture) waitReady(t *testing.T) {
	t.Helper()
	timeout := time.NewTimer(8 * time.Second)
	defer timeout.Stop()
	retry := time.NewTicker(40 * time.Millisecond)
	defer retry.Stop()
	for {
		res, err := f.local.Get("http://unix.invalid/api/v1/bootstrap/status")
		if err == nil {
			_ = res.Body.Close()
			if res.StatusCode == http.StatusOK {
				return
			}
		}
		select {
		case <-timeout.C:
			t.Fatal("API bootstrap listener was not ready")
		case <-retry.C:
		}
	}
}

func (f *apiFixture) bootstrap(t *testing.T) {
	t.Helper()
	f.call(t, true, "GET", "/api/v1/bootstrap/status", "", nil, 200, &server.OnboardingStatus{})
	var challenge server.BootstrapChallenge
	f.call(t, true, "POST", "/api/v1/bootstrap/begin", f.setupToken,
		map[string]any{"account": apiAccount, "password": f.password}, 200, &challenge)
	uri, err := url.Parse(challenge.TotpURI)
	require(t, err)
	f.totpKey, err = base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(uri.Query().Get("secret"))
	require(t, err)
	t.Cleanup(func() { clear(f.totpKey) })
	if remaining := 30 - time.Now().Unix()%30; remaining < 6 {
		time.Sleep(time.Duration(remaining)*time.Second + 100*time.Millisecond)
	}
	f.step = time.Now().Unix() / 30
	var result server.BootstrapResult
	f.call(t, true, "POST", "/api/v1/bootstrap/complete", f.setupToken,
		map[string]any{"challengeId": challenge.ChallengeId, "totp": f.code(f.step - 1)}, 200, &result)
	f.subject = work.ID(result.SubjectRef)
	if f.subject == (work.ID{}) || len(result.RecoveryCodes) != 10 {
		t.Fatal("initial owner or recovery codes are missing")
	}
	f.recoveryCode = result.RecoveryCodes[0]
	var status server.OnboardingStatus
	f.call(t, true, "GET", "/api/v1/bootstrap/status", "", nil, 200, &status)
	if status.Phase != server.OnboardingStatusPhaseReady || !status.Access.AdminMfaConfigured || !status.Access.LoginRateLimitEnabled {
		t.Fatal("persisted onboarding is not ready")
	}
	f.call(t, false, "POST", "/api/v1/bootstrap/begin", f.setupToken,
		map[string]any{"account": apiAccount, "password": f.password}, 404, nil)
	f.call(t, true, "POST", "/api/v1/bootstrap/begin", f.setupToken,
		map[string]any{"account": apiAccount, "password": f.password}, 403, nil)
}

func (f *apiFixture) verifySessions(t *testing.T, admin *pgx.Conn, otherOrg work.ID, dsns map[string]string, installation work.ID, key []byte) server.TokenIssued {
	t.Helper()
	login := "/api/v1/auth/login"
	verify := login + "/verify"
	status := "/api/v1/auth/session"
	f.call(t, false, "POST", login, "", map[string]string{"account": apiAccount, "password": rand.Text()}, 401, nil)
	var challenge server.MFAChallenge
	f.call(t, false, "POST", login, "", map[string]string{"account": apiAccount, "password": f.password}, 200, &challenge)
	body := map[string]string{"challengeToken": challenge.ChallengeToken, "totp": f.code(f.step)}
	var original server.SessionIssued
	results := make(chan apiResult, 2)
	for range 2 {
		go func() { results <- f.send(f.ctx, false, "POST", verify, "", body, nil) }()
	}
	loginWins := 0
	for range 2 {
		result := <-results
		require(t, result.err)
		switch result.status {
		case 200:
			loginWins++
			require(t, json.Unmarshal(result.body, &original))
		case 401:
		default:
			t.Fatalf("concurrent TOTP login returned HTTP %d", result.status)
		}
	}
	if loginWins != 1 {
		t.Fatal("concurrent TOTP submission did not have one successful login")
	}
	var rotated server.SessionRotated
	f.call(t, false, "POST", "/api/v1/auth/reauth", original.SessionToken,
		map[string]string{"password": f.password, "totp": f.code(f.step + 1)}, 200, &rotated)
	if rotated.SessionToken == "" || rotated.SessionToken == original.SessionToken || work.ID(rotated.SubjectRef) != f.subject {
		t.Fatal("reauthentication did not rotate the session")
	}
	f.call(t, false, "GET", status, original.SessionToken, nil, 401, nil)
	f.call(t, false, "GET", status, rotated.SessionToken, nil, 200, &server.SessionStatus{})
	f.call(t, false, "GET", status, f.setupToken, nil, 401, nil)
	f.call(t, false, "GET", "/api/v1/access", rotated.SessionToken, nil, 200, &server.AccessStatus{})

	tokenURL := func(org work.ID) string { return "/api/v1/organizations/" + org.String() + "/tokens" }
	input := map[string]any{"kind": "pat", "scopes": []string{"organizations:read"}}
	headers := map[string]string{"Idempotency-Key": rand.Text(), "Codename-Step-Up": strings.Repeat("A", 43)}
	f.callHeaders(t, false, "POST", tokenURL(f.org), rotated.SessionToken, input, headers, 403, nil)
	f.callHeaders(t, false, "POST", tokenURL(otherOrg), rotated.SessionToken, input, headers, 404, nil)

	t.Run("LoginAuditLockTimeout", func(t *testing.T) { f.checkAuditLockTimeout(t, admin, rotated.SessionToken) })
	apiToken := f.issuePAT(t, admin, installation, rotated.SessionToken, tokenURL(f.org))
	if f.migratorDSN != "" {
		t.Run("BackupResources", func(t *testing.T) {
			f.checkBackupResources(t, admin, installation, otherOrg, rotated.SessionToken, apiToken.Token)
		})
	}
	t.Run("OwnerLoginAfterRateLimit", func(t *testing.T) { f.checkLoginIsolation(t, admin, installation) })
	f.verifyPlanStorage(t, admin, dsns, installation, key, rotated.SessionToken, apiToken, otherOrg)

	t.Run("EdgeInventory", func(t *testing.T) {
		f.checkEdgeInventory(t, admin, installation, otherOrg, rotated.SessionToken, apiToken.Token)
	})

	logout := "/api/v1/auth/logout"
	execute(t, f.ctx, admin, "ALTER TABLE codename.installation_audit ADD CONSTRAINT test_audit_failure CHECK (action <> 'logout')")
	f.call(t, false, "POST", logout, rotated.SessionToken, map[string]string{}, 500, nil)
	f.call(t, false, "GET", status, rotated.SessionToken, nil, 200, &server.SessionStatus{})
	execute(t, f.ctx, admin, "ALTER TABLE codename.installation_audit DROP CONSTRAINT test_audit_failure")
	f.call(t, false, "POST", logout, rotated.SessionToken, map[string]string{}, 204, nil)
	f.call(t, false, "GET", status, rotated.SessionToken, nil, 401, nil)
	f.checkRecovery(t)
	return apiToken
}

func (f *apiFixture) checkRecovery(t *testing.T) {
	t.Helper()
	const login = "/api/v1/auth/login"
	var challenge server.MFAChallenge
	account := map[string]string{"account": apiAccount, "password": f.password}
	f.call(t, false, "POST", login, "", account, 200, &challenge)
	var recovered server.SessionIssued
	f.call(t, false, "POST", login+"/verify", "", map[string]string{"challengeToken": challenge.ChallengeToken, "recoveryCode": f.recoveryCode}, 200, &recovered)
	f.call(t, false, "POST", login, "", account, 200, &challenge)
	f.call(t, false, "POST", login+"/verify", "", map[string]string{"challengeToken": challenge.ChallengeToken, "recoveryCode": f.recoveryCode}, 403, nil)
	f.call(t, false, "GET", "/api/v1/auth/session", recovered.SessionToken, nil, 200, &server.SessionStatus{})
}

func (f *apiFixture) code(step int64) string {
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(step))
	mac := hmac.New(sha1.New, f.totpKey)
	mac.Write(counter[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 15
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[offset:])&0x7fffffff)%1000000)
}

func (f *apiFixture) call(t *testing.T, local bool, method, path, token string, body any, status int, out any) {
	t.Helper()
	f.callHeaders(t, local, method, path, token, body, nil, status, out)
}

func (f *apiFixture) callHeaders(t *testing.T, local bool, method, path, token string, body any, headers map[string]string, status int, out any) {
	t.Helper()
	result := f.send(f.ctx, local, method, path, token, body, headers)
	require(t, result.err)
	if result.status != status || result.headers.Get("Cache-Control") != "no-store" || result.headers.Get("X-Request-Id") == "" {
		var failure struct{ Code string }
		if result.status >= 400 {
			_ = json.Unmarshal(result.body, &failure)
		}
		t.Fatalf("%s %s: HTTP %d (%s), want %d with response headers", method, path, result.status, failure.Code, status)
	}
	if out != nil {
		require(t, json.Unmarshal(result.body, out))
	}
}

type apiResult struct {
	status  int
	headers http.Header
	body    []byte
	err     error
}

func (f *apiFixture) send(ctx context.Context, local bool, method, path, token string, body any, headers map[string]string) apiResult {
	origin, client := f.origin, f.management
	if local {
		origin, client = "http://unix.invalid", f.local
	}
	var payload io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return apiResult{err: err}
		}
		payload = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, origin+path, payload)
	if err != nil {
		return apiResult{err: err}
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	res, err := client.Do(req)
	if err != nil {
		return apiResult{err: err}
	}
	defer func() { _ = res.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(res.Body, 128<<10))
	return apiResult{status: res.StatusCode, headers: res.Header, body: data, err: err}
}
