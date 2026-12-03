//go:build linux && integration

package e2e

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/cp/bootstrap"
	"github.com/codename-dev/codename/internal/platform/requestproof"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/transport/egress"
)

const (
	advisoryAccount = "rc-owner@example.test"
	totpPeriod      = 30
	tokenTTL        = 3600
	// intakeWorker is the worker UID of the GitHub sockets: the intake socket admits it (no intake peer connects in
	// these cases) and the webhook verification peer runs as it.
	intakeWorker = 21001
)

var (
	aiScopes   = []string{"operations:read", "releases:read", "releases:write"}
	aiToolsets = []string{"deploy", "read"}
)

// advisoryCase is one (advisory, suite, cell) binding of test/security/rc/cases.json. control is the legitimate
// request the boundary must keep allowing; attack sends the advisory's request shapes and requires each refusal. The
// harness then requires that no victim row, no attacking-organization row count and no installation identity changed,
// and that no response or API log line carried a credential or planted secret.
type advisoryCase struct {
	id      string
	control func(t *testing.T, h *advisoryHarness)
	attack  func(t *testing.T, h *advisoryHarness)
}

type advisorySuite struct {
	name  string
	cell  string
	cases []advisoryCase
}

// TestCriticalAdvisories reproduces the control-plane cell of the Critical advisories the RC ledger binds to the E2E
// and CH suites. The attacker holds the strongest tenant principals: the installation owner's MFA session (an
// organization admin), a project-scoped AI token and an inventory-reading PAT. The victim is a second organization of
// the same installation with every resource kind an attack names. The API role runs in this process through the same
// entry point as codename-server.
func TestCriticalAdvisories(t *testing.T) {
	h := newAdvisoryHarness(t)
	for _, suite := range advisorySuites() {
		t.Run(suite.name, func(t *testing.T) {
			for _, advisory := range suite.cases {
				t.Run(advisory.id, func(t *testing.T) {
					t.Run(suite.cell, func(t *testing.T) { h.run(t, advisory) })
				})
			}
		})
	}
}

type advisoryHarness struct {
	plane       *controlPlane
	ready       controlPlaneReady
	api         *managementClient
	webhook     string
	hookKey     string
	logs        *apiLogs
	totp        *authenticator
	subject     string
	owner, ai   string
	reader      string
	own, victim tenantSeed
	tables      []string
	secrets     [][]byte
	record      *advisoryRecord
	sink        *os.File
	// memo carries what a case's control created, such as a plan ID, to its attack.
	memo map[string]string
}

func newAdvisoryHarness(t *testing.T) *advisoryHarness {
	t.Helper()
	dir := t.TempDir()
	require(t, os.Chmod(dir, 0o700))
	plane, ready := startControlPlane(t, t.Context(), dir)
	h := &advisoryHarness{plane: plane, ready: ready}
	h.secret("setup token", []byte(ready.SetupToken))
	h.api = newManagementClient(t, ready)
	h.logs = &apiLogs{}
	stop := runAPIRole(t, ready.Env, h.logs)
	h.bootstrapOwner(t)
	h.seed(t)
	stop()
	// The webhook route exists only when the API starts in the public profile, as the GitHub intake test seeds it.
	_, err := plane.admin.Exec(plane.ctx, "UPDATE codename.installations SET access_profile='public', issuance_locked=false WHERE id=$1",
		plane.installation.String())
	require(t, err)
	env := h.webhookEnvironment(t, dir)
	runAPIRole(t, env, h.logs)
	h.ai = h.issueToken(t, map[string]any{"kind": "ai", "projectRef": h.own.Project, "scopes": aiScopes,
		"toolsets": aiToolsets, "risk": "change", "ipAllowlist": []string{"127.0.0.0/8"}, "ttlSeconds": tokenTTL})
	h.reader = h.issueToken(t, patBody())
	h.tables, err = plane.orgTables()
	require(t, err)
	if path := os.Getenv("CN_RC_OBSERVATIONS"); path != "" {
		h.sink, err = os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		require(t, err)
		t.Cleanup(func() { require(t, h.sink.Close()) })
	}
	return h
}

func (h *advisoryHarness) webhookEnvironment(t *testing.T, dir string) map[string]string {
	t.Helper()
	sockets := filepath.Join(dir, "intake")
	require(t, os.Mkdir(sockets, 0o750))
	require(t, os.Chmod(sockets, 0o2750))
	reserved, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", "127.0.0.1:0")
	require(t, err)
	address := reserved.Addr().String()
	require(t, reserved.Close())
	h.webhook = "http://" + address
	// The worker verifies each delivery at receipt with the hook's secret; the peer holds the own organization's.
	h.hookKey = rand.Text()
	h.secret("webhook key", []byte(h.hookKey))
	verify := startVerifyPeer(t, filepath.Join(dir, "verify"), intakeWorker,
		[]verifyBinding{{Organization: h.own.Org, Version: h.own.Versions["webhook"], Key: h.hookKey}})
	env := map[string]string{"CODENAME_WEBHOOK_ADDRESS": address, "CODENAME_GITHUB_WORKER_UID": strconv.Itoa(intakeWorker),
		"CODENAME_GITHUB_INTAKE_SOCKET": filepath.Join(sockets, "github-intake.sock"), "CODENAME_GITHUB_VERIFY_SOCKET": verify}
	for name, value := range h.ready.Env {
		env[name] = value
	}
	return env
}

// seed creates the attacking organization's resources under the owner and the victim organization.
func (h *advisoryHarness) seed(t *testing.T) {
	t.Helper()
	p := h.plane
	require(t, p.owner())
	var session string
	require(t, p.admin.QueryRow(p.ctx, `SELECT u.id::text, s.id::text FROM codename.users u JOIN codename.human_sessions s ON s.user_id=u.id
WHERE u.account_name=$1 AND s.revoked_at IS NULL ORDER BY s.authenticated_at DESC LIMIT 1`, advisoryAccount).Scan(&h.subject, &session))
	var err error
	h.own, err = p.seedTenant(p.org, h.subject, session, "own", 1)
	require(t, err)
	h.victim, err = p.seedTenant("", "", "", "victim", 2)
	require(t, err)
	h.secret("planted own value", h.own.secrets()...)
	h.secret("planted victim value", h.victim.secrets()...)
}

// advisoryRecord is what one binding observed: each request and its answer, and the effect check.
type advisoryRecord struct {
	Test         string        `json:"test"`
	Observations []observation `json:"observations"`
	Unchanged    []string      `json:"unchanged"`
	Failed       bool          `json:"failed"`
}

type observation struct {
	Phase     string `json:"phase"`
	Principal string `json:"principal"`
	Request   string `json:"request"`
	Method    string `json:"method"`
	Status    int    `json:"status"`
	Code      string `json:"code,omitempty"`
}

// secret keeps credentials and planted values of one kind, which no reply and no API log line may carry, and lists
// them for the harness's output.
func (h *advisoryHarness) secret(kind string, values ...[]byte) {
	h.secrets = append(h.secrets, values...)
	runSecrets.keep(kind, values...)
}

// flush writes the binding's observation record to the evidence sink and ends the record.
func (h *advisoryHarness) flush(t *testing.T) {
	h.record.Failed = t.Failed()
	if h.sink != nil {
		line, err := json.Marshal(h.record)
		if err == nil {
			_, err = h.sink.Write(append(line, '\n'))
		}
		if err != nil {
			t.Errorf("observation record: %v", err)
		}
	}
	h.record = nil
}

func (h *advisoryHarness) run(t *testing.T, advisory advisoryCase) {
	h.record, h.memo = &advisoryRecord{Test: t.Name()}, map[string]string{}
	defer h.flush(t)
	require(t, h.plane.resetMeters(h.own.Org))
	if advisory.control != nil {
		advisory.control(t, h)
	}
	before, err := h.plane.snapshot(h.tables, h.victim.Org, h.own.Org)
	require(t, err)
	phase := len(h.record.Observations)
	advisory.attack(t, h)
	for index := range h.record.Observations[phase:] {
		h.record.Observations[phase+index].Phase = "attack"
	}
	after, err := h.plane.snapshot(h.tables, h.victim.Org, h.own.Org)
	require(t, err)
	if changed := before.changes(after); len(changed) > 0 {
		t.Fatalf("refused requests changed state: %s", strings.Join(changed, ", "))
	}
	h.record.Unchanged = []string{"victim organization rows", "attacking organization row counts", "installation identities"}
	t.Logf("effect: %d organization tables of the victim unchanged, attacking organization row counts unchanged, "+
		"installation owners, users and memberships unchanged", len(h.tables))
	logs := h.logs.text()
	for _, value := range h.secrets {
		if bytes.Contains(logs, value) {
			t.Fatal("API log carries a credential or planted secret")
		}
	}
	t.Logf("secrets: none of %d planted values and credentials in responses or the API log", len(h.secrets))
}

// actor sends requests as one principal and records each answer for the evidence.
type actor struct {
	h     *advisoryHarness
	name  string
	token string
}

func (h *advisoryHarness) as(name string) actor {
	switch name {
	case "owner":
		return actor{h, name, h.owner}
	case "ai":
		return actor{h, name, h.ai}
	case "reader":
		return actor{h, name, h.reader}
	}
	return actor{h, name, ""}
}

// bearer is a caller presenting token, which is not a credential the API issued for that purpose.
func (h *advisoryHarness) bearer(name, token string) actor { return actor{h, name, token} }

// local sends a request over the bootstrap socket and records it like a management request.
func (h *advisoryHarness) local(t *testing.T, label, method, path, token string, body any) apiReply {
	t.Helper()
	reply := h.api.bootstrap(t, method, path, token, body)
	h.observe(t, "local", label, reply)
	return reply
}

func (a actor) get(t *testing.T, label, path string) apiReply {
	t.Helper()
	return a.send(t, label, http.MethodGet, path, nil, nil)
}

// plan posts a plan request with a fresh Idempotency-Key.
func (a actor) plan(t *testing.T, label, path string, body any) apiReply {
	t.Helper()
	return a.send(t, label, http.MethodPost, path, body, idempotent())
}

func (a actor) send(t *testing.T, label, method, path string, body any, headers map[string]string) apiReply {
	t.Helper()
	reply := a.h.api.call(t, method, path, a.token, body, headers)
	a.h.observe(t, a.name, label, reply)
	return reply
}

func (h *advisoryHarness) observe(t *testing.T, principal, label string, reply apiReply) {
	t.Helper()
	if h.record != nil {
		h.record.Observations = append(h.record.Observations, observation{Phase: "control", Principal: principal,
			Request: redacted(label), Method: reply.method, Status: reply.status, Code: reply.code})
		t.Logf("%s: %s %s %s -> HTTP %d %s", principal, redacted(label), reply.method, redacted(reply.path), reply.status, reply.code)
	}
	for _, value := range h.secrets {
		if bytes.Contains(reply.body, value) {
			t.Fatalf("%s: response carries %s", redacted(label), runSecrets.label(value))
		}
	}
}

func idempotent() map[string]string {
	return map[string]string{"Idempotency-Key": rand.Text()}
}

// refused requires the exact refusal: status and stable problem code. A mismatch fails the binding but the remaining
// request shapes still run, so one run reports every answer that differs.
func refused(t *testing.T, reply apiReply, status int, code string) {
	t.Helper()
	if reply.status != status || reply.code != code {
		t.Errorf("%s %s: HTTP %d %s, want %d %s: %s", reply.method, redacted(reply.path), reply.status, reply.code, status, code, truncated(reply.body))
	}
}

// hidden requires the answer for a resource the caller may not see: the same as for one that does not exist.
func hidden(t *testing.T, reply apiReply) {
	t.Helper()
	refused(t, reply, http.StatusNotFound, "E-RES-001")
}

func allowed(t *testing.T, reply apiReply, status int) {
	t.Helper()
	if reply.status != status {
		t.Errorf("%s %s: HTTP %d %s, want %d: %s", reply.method, redacted(reply.path), reply.status, reply.code, status, truncated(reply.body))
	}
}

// truncated shows a reply body redacted, cut after 600 bytes.
func truncated(body []byte) string {
	shown := redacted(body)
	if len(shown) > 600 {
		return shown[:600] + "…"
	}
	return shown
}

// apiLogs keeps the API role's structured log for the secret scan.
type apiLogs struct {
	mu   sync.Mutex
	data bytes.Buffer
}

func (l *apiLogs) text() []byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	return bytes.Clone(l.data.Bytes())
}

func (l *apiLogs) Write(line []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.data.Write(line)
}

// runAPIRole runs bootstrap.Run with --role api in this process, the entry point of cmd/codename-server, and returns
// once the role logged its started phase. stop cancels it and requires exit 0 after a stopped phase; cleanup stops it
// if the test did not.
func runAPIRole(t *testing.T, env map[string]string, logs *apiLogs) (stop func()) {
	t.Helper()
	for name, value := range env {
		t.Setenv(name, value)
	}
	reader, writer := io.Pipe()
	ctx, cancel := context.WithCancel(context.WithoutCancel(t.Context()))
	done := make(chan int, 1)
	go func() {
		code := bootstrap.Run(ctx, []string{"--role", "api"}, writer)
		_ = writer.Close()
		done <- code
	}()
	started, drained := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(drained)
		var once sync.Once
		scanner := bufio.NewScanner(reader)
		scanner.Buffer(make([]byte, 64<<10), 1<<20)
		for scanner.Scan() {
			line := scanner.Bytes()
			_, _ = logs.Write(append(bytes.Clone(line), '\n'))
			var record struct{ Component, Phase string }
			if json.Unmarshal(line, &record) == nil && record.Component == "api" && record.Phase == "started" {
				once.Do(func() { close(started) })
			}
		}
		_, _ = io.Copy(io.Discard, reader)
	}()
	var once sync.Once
	stop = func() {
		once.Do(func() {
			cancel()
			code := <-done
			<-drained
			if code != 0 || !bytes.Contains(logs.text(), []byte(`"phase":"stopped"`)) {
				t.Errorf("API role did not stop cleanly (exit %d)", code)
			}
		})
	}
	t.Cleanup(stop)
	timer := time.NewTimer(time.Minute)
	defer timer.Stop()
	select {
	case <-started:
	case code := <-done:
		done <- code
		t.Fatalf("API role exited %d before it started: %s", code, redacted(logs.text()))
	case <-timer.C:
		t.Fatalf("API role did not log its started phase: %s", redacted(logs.text()))
	}
	return stop
}

// managementClient calls the management API over HTTPS and the bootstrap API over its Unix socket. inspect, when set,
// sees every reply before the caller does.
type managementClient struct {
	origin  string
	remote  *http.Client
	local   *http.Client
	inspect func(*testing.T, apiReply)
}

type apiReply struct {
	method, path string
	status       int
	body         []byte
	code         string
	requestID    string
	etag         string
	header       http.Header
}

func newManagementClient(t *testing.T, ready controlPlaneReady) *managementClient {
	t.Helper()
	certificate, err := os.ReadFile(ready.CA)
	require(t, err)
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(certificate) {
		t.Fatal("management CA is not PEM")
	}
	// A request offered with 100-continue waits for the server's first answer before it sends its body.
	remote := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, DisableKeepAlives: true,
		ExpectContinueTimeout: 15 * time.Second}
	local := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return egress.DialFixtureUnix(ctx, ready.Socket)
	}}
	t.Cleanup(remote.CloseIdleConnections)
	t.Cleanup(local.CloseIdleConnections)
	redirect := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &managementClient{origin: ready.Origin,
		remote: &http.Client{Transport: remote, Timeout: 20 * time.Second, CheckRedirect: redirect},
		local:  &http.Client{Transport: local, Timeout: 20 * time.Second, CheckRedirect: redirect}}
}

func (c *managementClient) call(t *testing.T, method, path, token string, body any, headers map[string]string) apiReply {
	t.Helper()
	return c.send(t, c.remote, c.origin, method, path, token, body, headers)
}

func (c *managementClient) bootstrap(t *testing.T, method, path, token string, body any) apiReply {
	t.Helper()
	// The bootstrap listener accepts only its fixed Unix origin as Host.
	return c.send(t, c.local, "http://unix.invalid", method, path, token, body, nil)
}

func (c *managementClient) send(t *testing.T, client *http.Client, base, method, path, token string, body any,
	headers map[string]string) apiReply {
	t.Helper()
	var payload io.Reader
	if raw, ok := body.([]byte); ok {
		payload = bytes.NewReader(raw)
	} else if body != nil {
		encoded, err := json.Marshal(body)
		require(t, err)
		payload = bytes.NewReader(encoded)
	}
	request, err := http.NewRequestWithContext(t.Context(), method, base+path, payload)
	require(t, err)
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	for name, value := range headers {
		if strings.EqualFold(name, "Host") {
			// The client sends Host from this field only; the connection and TLS name still follow base.
			request.Host = value
			continue
		}
		request.Header.Set(name, value)
	}
	response, err := client.Do(request)
	require(t, err)
	defer func() { _ = response.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(response.Body, 4<<20))
	require(t, err)
	reply := apiReply{method: method, path: path, status: response.StatusCode, body: data, requestID: response.Header.Get("X-Request-Id"),
		etag: response.Header.Get("ETag"), header: response.Header}
	if response.StatusCode >= 400 {
		var problem struct {
			Code      string `json:"code"`
			RequestID string `json:"requestId"`
		}
		if json.Unmarshal(data, &problem) == nil {
			reply.code = problem.Code
			if problem.RequestID != reply.requestID {
				t.Fatalf("%s %s: problem requestId %q, header %q", method, redacted(path), problem.RequestID, reply.requestID)
			}
		}
	}
	if c.inspect != nil {
		c.inspect(t, reply)
	}
	return reply
}

// authenticator produces RFC 6238 codes the server accepts: a step within one of the current one, above the last
// step used, with at least ten seconds of validity left.
type authenticator struct {
	key  []byte
	last int64
	// used is the last code the server accepted, kept for the replay case.
	used string
}

func (a *authenticator) code(t *testing.T) string {
	t.Helper()
	now := time.Now().Unix()
	step := max(a.last+1, now/totpPeriod-1)
	if (step+2)*totpPeriod-now < 10 {
		step++
	}
	// A step is accepted from (step-1)*30 on. Waiting for that instant follows the server's window, not a guessed delay.
	if wait := time.Until(time.Unix((step-1)*totpPeriod, 0)); wait > 0 {
		timer := time.NewTimer(wait)
		select {
		case <-timer.C:
		case <-t.Context().Done():
			timer.Stop()
			t.Fatal("context ended while waiting for a TOTP step")
		}
	}
	a.last = step
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(step))
	mac := hmac.New(sha1.New, a.key)
	mac.Write(counter[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 15
	a.used = fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[offset:])&0x7fffffff)%1000000)
	return a.used
}

func decode(t *testing.T, reply apiReply, status int, what string, into any) {
	t.Helper()
	if reply.status != status {
		t.Fatalf("%s: %s %s HTTP %d (%s), want %d: %s", what, reply.method, redacted(reply.path), reply.status, reply.code, status, truncated(reply.body))
	}
	if into != nil {
		require(t, json.Unmarshal(reply.body, into))
	}
}

// ownerAccount is the installation owner the local operator approved, with every secret the API issued on the way.
type ownerAccount struct {
	password, totpSecret, challengeToken, session string
	recoveryCodes                                 []string
	totp                                          *authenticator
}

// secrets lists the owner's credentials for canary checks.
func (o ownerAccount) secrets() [][]byte {
	secrets := [][]byte{[]byte(o.password), []byte(o.totpSecret), []byte(o.challengeToken), []byte(o.session)}
	for _, code := range o.recoveryCodes {
		secrets = append(secrets, []byte(code))
	}
	return secrets
}

// approveOwner runs local approval over the bootstrap socket and logs in with MFA, as the CLI does.
func (c *managementClient) approveOwner(t *testing.T, setupToken, account string) ownerAccount {
	t.Helper()
	owner := ownerAccount{password: rand.Text()}
	runSecrets.keep("owner credential", []byte(owner.password))
	decode(t, c.bootstrap(t, http.MethodGet, "/api/v1/bootstrap/status", "", nil), 200, "bootstrap status", nil)
	var challenge struct {
		ChallengeID string `json:"challengeId"`
		TotpURI     string `json:"totpURI"`
	}
	decode(t, c.bootstrap(t, http.MethodPost, "/api/v1/bootstrap/begin", setupToken,
		map[string]string{"account": account, "password": owner.password}), 200, "bootstrap begin", &challenge)
	uri, err := url.Parse(challenge.TotpURI)
	require(t, err)
	owner.totpSecret = uri.Query().Get("secret")
	runSecrets.keep("owner credential", []byte(owner.totpSecret))
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(owner.totpSecret)
	require(t, err)
	owner.totp = &authenticator{key: key}
	var result struct {
		RecoveryCodes []string `json:"recoveryCodes"`
	}
	decode(t, c.bootstrap(t, http.MethodPost, "/api/v1/bootstrap/complete", setupToken,
		map[string]string{"challengeId": challenge.ChallengeID, "totp": owner.totp.code(t)}), 200, "bootstrap complete", &result)
	owner.recoveryCodes = result.RecoveryCodes
	for _, code := range owner.recoveryCodes {
		runSecrets.keep("owner credential", []byte(code))
	}
	var login struct {
		ChallengeToken string `json:"challengeToken"`
	}
	decode(t, c.call(t, http.MethodPost, "/api/v1/auth/login", "", map[string]string{"account": account, "password": owner.password}, nil),
		200, "login", &login)
	owner.challengeToken = login.ChallengeToken
	runSecrets.keep("owner credential", []byte(owner.challengeToken))
	var session struct {
		SessionToken string `json:"sessionToken"`
	}
	decode(t, c.call(t, http.MethodPost, "/api/v1/auth/login/verify", "",
		map[string]string{"challengeToken": login.ChallengeToken, "totp": owner.totp.code(t)}, nil), 200, "login MFA", &session)
	owner.session = session.SessionToken
	runSecrets.keep("owner credential", []byte(owner.session))
	return owner
}

func (h *advisoryHarness) bootstrapOwner(t *testing.T) {
	t.Helper()
	account := h.api.approveOwner(t, h.ready.SetupToken, advisoryAccount)
	h.totp, h.owner = account.totp, account.session
	h.secret("owner credential", account.secrets()...)
}

// issueToken issues a token with the owner's step-up proof bound to the exact request body.
func (h *advisoryHarness) issueToken(t *testing.T, body map[string]any) string {
	t.Helper()
	var project work.ID
	if ref, ok := body["projectRef"].(string); ok {
		var err error
		project, err = work.ParseID(ref)
		require(t, err)
	}
	proof := h.stepUp(t, "createToken", project, requestDigest(t, body))
	var issued struct {
		Token string `json:"token"`
	}
	headers := idempotent()
	headers["Codename-Step-Up"] = proof
	decode(t, h.api.call(t, http.MethodPost, "/api/v1/organizations/"+h.own.Org+"/tokens", h.owner, body, headers), 201,
		fmt.Sprintf("token %v", body["kind"]), &issued)
	h.secret(fmt.Sprintf("%v token", body["kind"]), []byte(issued.Token))
	return issued.Token
}

// requestDigest is the step-up digest of a JSON request body: SHA-256 over its RFC 8785 canonical form, which the API
// and the CLI compute for createToken.
func requestDigest(t *testing.T, body any) work.Digest {
	t.Helper()
	encoded, err := json.Marshal(body)
	require(t, err)
	digest, err := requestproof.Digest(encoded)
	require(t, err)
	return digest
}

// stepUp returns the owner's one-use proof for an operation in the own organization.
func (h *advisoryHarness) stepUp(t *testing.T, operation string, project work.ID, digest work.Digest) string {
	t.Helper()
	return h.stepUpFor(t, operation, project, work.ID{}, digest)
}

// stepUpFor is stepUp bound also to the operation's target.
func (h *advisoryHarness) stepUpFor(t *testing.T, operation string, project, target work.ID, digest work.Digest) string {
	t.Helper()
	proof := h.api.stepUpFor(t, h.owner, h.totp, operation, h.own.Org, project, target, digest)
	h.secret("step-up proof", []byte(proof))
	return proof
}

// stepUp returns a session's one-use proof for an operation with the given request digest.
func (c *managementClient) stepUp(t *testing.T, session string, totp *authenticator, operation, org string, project work.ID,
	digest work.Digest) string {
	t.Helper()
	return c.stepUpFor(t, session, totp, operation, org, project, work.ID{}, digest)
}

// stepUpFor returns a session's one-use proof bound also to the operation's target, such as the enrollment an approval
// decides.
func (c *managementClient) stepUpFor(t *testing.T, session string, totp *authenticator, operation, org string, project, target work.ID,
	digest work.Digest) string {
	t.Helper()
	// The code comes first: waiting for the next TOTP window must not age the challenge.
	code := totp.code(t)
	request := map[string]string{"operation": operation, "orgRef": org, "requestDigest": "sha256:" + digest.String()}
	if project != (work.ID{}) {
		request["projectRef"] = project.String()
	}
	if target != (work.ID{}) {
		request["targetRef"] = target.String()
	}
	var challenge struct {
		ChallengeID string `json:"challengeId"`
	}
	decode(t, c.call(t, http.MethodPost, "/api/v1/auth/step-up/challenge", session, request, nil), 200, "step-up challenge", &challenge)
	var proof struct {
		Proof string `json:"proof"`
	}
	decode(t, c.call(t, http.MethodPost, "/api/v1/auth/step-up/verify", session,
		map[string]string{"challengeId": challenge.ChallengeID, "totp": code}, nil), 200, "step-up verify", &proof)
	return proof.Proof
}
