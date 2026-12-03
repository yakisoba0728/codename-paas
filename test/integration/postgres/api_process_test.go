//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/domain/identity"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/clock"
	"github.com/codename-dev/codename/internal/platform/execargv"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/jackc/pgx/v5"
)

const apiAccount = "administrator@example.test"

type apiFixture struct {
	binary                       string
	apiPID                       int
	ctx                          context.Context
	local, management            *http.Client
	origin, setupToken, password string
	workerDSN, migratorDSN       string
	socket                       string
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

// loopbackAddress reserves a free loopback port for an API process's management listener.
func loopbackAddress(t *testing.T, ctx context.Context) string {
	t.Helper()
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	require(t, err)
	address := listener.Addr().String()
	require(t, listener.Close())
	return address
}

func testAPIProcessWith(t *testing.T, ctx context.Context, admin *pgx.Conn, root string, dsns map[string]string, withBackups bool,
	check func(*apiFixture, work.ID, work.ID, []byte)) {
	t.Helper()
	testAPIProcessWithHooks(t, ctx, admin, root, dsns, withBackups, nil, nil, check)
}

func testAPIProcessWithHooks(t *testing.T, ctx context.Context, admin *pgx.Conn, root string, dsns map[string]string, withBackups bool,
	extra []string, beforeBootstrap func(*apiFixture, work.ID) bool, check func(*apiFixture, work.ID, work.ID, []byte)) {
	t.Helper()
	address := loopbackAddress(t, ctx)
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
	_, err := admin.Exec(ctx, `INSERT INTO codename.installations(id, access_profile, isolation_profile, management_origin)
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
	fixture.socket = socket
	keyFile, dsnFile := filepath.Join(workDir, "key"), filepath.Join(workDir, "dsn")
	require(t, os.Chmod(workDir, 0o700))
	require(t, os.WriteFile(keyFile, key, 0o600))
	require(t, os.WriteFile(dsnFile, []byte(dsns["api"]), 0o600))

	fixture.useBootstrapSocket(t, socket, 3*time.Second)
	t.Cleanup(fixture.management.CloseIdleConnections)

	fixture.binary = buildServer(t, ctx, root, workDir)
	env := []string{
		"CODENAME_INSTALLATION_ID=" + installation.String(),
		"CODENAME_MANAGEMENT_ADDRESS=" + address,
		"CODENAME_BOOTSTRAP_SOCKET=" + socket,
		"CODENAME_IDENTITY_KEY_FILE=" + keyFile,
		"CODENAME_DATABASE_DSN_FILE=" + dsnFile,
	}
	env = append(env, extra...)
	launch := func(t *testing.T) func(apiExit) string {
		t.Helper()
		proc, stop := launchRoleBinary(t, ctx, fixture.binary, "api", env)
		fixture.apiPID = proc.Pid
		return stop
	}
	stop := launch(t)
	defer stop(exitDrained)

	fixture.waitReady(t)
	adminClosed := beforeBootstrap != nil && beforeBootstrap(&fixture, installation)
	fixture.bootstrap(t)
	if !adminClosed {
		require(t, admin.QueryRow(ctx, "SELECT org_id::text FROM codename.installation_owners WHERE installation_id=$1", installation.String()).
			Scan((*stringID)(&fixture.org)))
	}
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
	_, stop := startRoleBinary(t, ctx, buildServer(t, ctx, root, directory), "api", env)
	return stop
}

// apiExit is how a test ends a role process and what it expects of the exit.
type apiExit int

const (
	exitDrained apiExit = iota // SIGTERM and a clean exit
	exitKilled                 // SIGKILL
	exitForced                 // SIGTERM while a request outlasts the shutdown deadline
)

func buildServer(t *testing.T, ctx context.Context, root, directory string) string {
	t.Helper()
	if binary := os.Getenv("CN_TEST_API_BINARY"); binary != "" {
		return binary
	}
	binary := filepath.Join(directory, "codename-server")
	coverdir := os.Getenv("CN_TEST_API_COVERDIR")
	if output, err := execargv.BuildFixtureAPI(ctx, root, binary, coverdir != ""); err != nil {
		t.Fatalf("API binary build failed: %v: %s", err, output)
	}
	return binary
}

func startRoleBinary(t *testing.T, ctx context.Context, binary, role string, env []string) (*os.Process, func()) {
	t.Helper()
	proc, stop := launchRoleBinary(t, ctx, binary, role, env)
	return proc, func() { stop(exitDrained) }
}

// launchRoleBinary returns a stop function that ends the role the way the
// test asks, checks that exit, and reports the role's stderr.
func launchRoleBinary(t *testing.T, ctx context.Context, binary, role string, env []string) (*os.Process, func(apiExit) string) {
	t.Helper()
	if coverdir := os.Getenv("CN_TEST_API_COVERDIR"); coverdir != "" {
		env = append(env, "GOCOVERDIR="+coverdir)
	}
	expectLifecycle := role != "worker" && !slices.ContainsFunc(env, func(variable string) bool {
		return strings.HasPrefix(variable, "CODENAME_ROLE_CONFIG=")
	})
	var logs bytes.Buffer
	var stderr io.Writer = &logs
	traceDir := os.Getenv("CN_TEST_CP_TRACE_DIR")
	if traceDir != "" {
		// The measurement runner traces its own scavenger. The roles only emit gctrace.
		env = append(env, "GODEBUG=gctrace=1")
		root, err := os.OpenRoot(traceDir)
		require(t, err)
		t.Cleanup(func() { require(t, root.Close()) })
		trace, err := root.OpenFile(role+".log", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		require(t, err)
		t.Cleanup(func() { require(t, trace.Close()) })
		stderr = io.MultiWriter(&logs, &cpTraceWriter{file: trace})
	}
	proc, wait, err := execargv.StartFixtureRole(ctx, binary, role, env, stderr, traceDir != "")
	require(t, err)
	var once sync.Once
	stop := func(exit apiExit) string {
		t.Helper()
		once.Do(func() {
			if exit == exitKilled {
				require(t, proc.Kill())
				if wait() == nil {
					t.Fatalf("CP %s exited without the kill signal", role)
				}
				return
			}
			_ = proc.Signal(testkit.TerminationSignal)
			err := wait()
			stderr := logs.String()
			tail := stderr[max(0, len(stderr)-4096):]
			if exit == exitForced {
				var status interface{ ExitCode() int }
				if !errors.As(err, &status) || status.ExitCode() <= 0 {
					t.Errorf("CP %s process did not fail its forced close: %v\nstderr tail:\n%s", role, err, tail)
				}
				return
			}
			if err != nil {
				t.Errorf("CP %s process failed: %v\nstderr tail:\n%s", role, err, tail)
			}
			if expectLifecycle && (!strings.Contains(stderr, `"phase":"started"`) || !strings.Contains(stderr, `"phase":"stopped"`)) {
				t.Errorf("CP %s process did not record its lifecycle\nstderr tail:\n%s", role, tail)
			}
		})
		return logs.String()
	}
	t.Cleanup(func() { stop(exitDrained) })
	return proc, stop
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

func (f *apiFixture) code(step int64) string { return totpCode(f.totpKey, step) }

func (f *apiFixture) call(t *testing.T, local bool, method, path, token string, body any, status int, out any) time.Time {
	t.Helper()
	return f.callHeaders(t, local, method, path, token, body, nil, status, out)
}

func (f *apiFixture) callHeaders(t *testing.T, local bool, method, path, token string, body any, headers map[string]string, status int, out any) time.Time {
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
	return result.receivedAt
}

type apiResult struct {
	status     int
	headers    http.Header
	body       []byte
	err        error
	receivedAt time.Time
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
	return apiResult{status: res.StatusCode, headers: res.Header, body: data, err: err, receivedAt: time.Now()}
}
