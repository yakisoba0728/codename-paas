//go:build integration

package postgres_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/jackc/pgx/v5"
)

func (f *apiFixture) checkAuditLockTimeout(t *testing.T, admin *pgx.Conn, session string) {
	t.Helper()
	tx, err := admin.Begin(f.ctx)
	require(t, err)
	defer func() { _ = tx.Rollback(f.ctx) }()
	_, err = tx.Exec(f.ctx, "LOCK TABLE codename.installation_audit IN SHARE MODE")
	require(t, err)

	ctx, cancel := context.WithTimeout(f.ctx, 20*time.Second)
	defer cancel()
	results := make(chan apiResult, 9)
	password := rand.Text()
	for i := range cap(results) {
		input := map[string]string{"account": fmt.Sprintf("%d-locked-audit@example.test", i), "password": password}
		go func() { results <- f.send(ctx, false, "POST", "/api/v1/auth/login", "", input, nil) }()
	}
	for range cap(results) {
		result := <-results
		require(t, result.err)
		var problem server.Problem
		require(t, json.Unmarshal(result.body, &problem))
		if result.status != http.StatusUnauthorized || problem.Code != string(errcode.AUTH001) {
			t.Fatalf("anonymous login with blocked audit returned HTTP %d, code %s", result.status, problem.Code)
		}
	}
	known, elapsed := f.timedLogin(ctx, nil, map[string]string{"account": apiAccount, "password": password})
	require(t, known.err)
	var problem server.Problem
	require(t, json.Unmarshal(known.body, &problem))
	if known.status != http.StatusServiceUnavailable || problem.Code != string(errcode.PLATFORM002) ||
		!problem.Retryable || known.headers.Get("Retry-After") == "" || elapsed < time.Second || elapsed >= 10*time.Second {
		t.Fatalf("attributed login with blocked audit returned HTTP %d, code %s", known.status, problem.Code)
	}
	var waiters int
	require(t, tx.QueryRow(f.ctx, `SELECT count(*) FROM pg_catalog.pg_locks
WHERE relation = 'codename.installation_audit'::regclass AND NOT granted`).Scan(&waiters))
	if waiters != 0 {
		t.Fatalf("%d sessions still waiting on the audit lock", waiters)
	}

	// These reads must finish while the audit lock is still held.
	f.call(t, true, "GET", "/api/v1/bootstrap/status", "", nil, 200, &server.OnboardingStatus{})
	f.call(t, false, "GET", "/api/v1/auth/session", session, nil, 200, &server.SessionStatus{})
}

// timedLogin waits for the server's own answer, bounded only by ctx, and reports its latency.
func (f *apiFixture) timedLogin(ctx context.Context, transport http.RoundTripper, body map[string]string) (apiResult, time.Duration) {
	fixture := *f
	fixture.management = &http.Client{Transport: transport}
	started := time.Now()
	result := fixture.send(ctx, false, "POST", "/api/v1/auth/login", "", body, nil)
	return result, time.Since(started)
}

// loopbackPeer connects to the management listener from another loopback address, so the server sees another TCP peer.
func loopbackPeer(source string) http.RoundTripper {
	return &http.Transport{DialContext: testkit.LoopbackDialer(netip.MustParseAddr(source)), DisableKeepAlives: true}
}

func expectThrottled(t *testing.T, result apiResult, label string) {
	t.Helper()
	require(t, result.err)
	var problem server.Problem
	if result.status != http.StatusTooManyRequests || json.Unmarshal(result.body, &problem) != nil ||
		problem.Code != string(errcode.AUTH004) || result.headers.Get("Retry-After") == "" {
		t.Fatalf("%s: HTTP %d (%s), want 429 %s", label, result.status, problem.Code, errcode.AUTH004)
	}
}

func (f *apiFixture) checkLoginIsolation(t *testing.T, admin *pgx.Conn, installation work.ID) {
	t.Helper()
	const login = "/api/v1/auth/login"
	count := func(code string) int {
		t.Helper()
		var n int
		require(t, admin.QueryRow(f.ctx, `SELECT count(*) FROM codename.installation_audit
WHERE installation_id=$1 AND action='startLogin' AND safe_fields->>'code'=$2`, installation.String(), code).Scan(&n))
		return n
	}
	before := count(string(errcode.AUTH004))
	for i := range 33 {
		result := f.send(f.ctx, false, "POST", login, "", map[string]string{
			"account": fmt.Sprintf("absent-%d@example.test", i), "password": f.password,
		}, nil)
		require(t, result.err)
		if result.status == 429 {
			break
		}
		if result.status != 401 || i == 32 {
			t.Fatalf("fixture login returned %d on attempt %d", result.status, i+1)
		}
	}
	ctx, cancel := context.WithTimeout(f.ctx, 4*time.Second)
	defer cancel()
	results := make(chan apiResult, 8)
	for i := range cap(results) {
		go func() {
			results <- f.send(ctx, false, "POST", login, "", map[string]string{
				"account": fmt.Sprintf("throttled-%d@example.test", i), "password": f.password,
			}, nil)
		}()
	}
	for range cap(results) {
		result := <-results
		require(t, result.err)
		if result.status != 429 {
			t.Fatalf("login above source quota returned %d", result.status)
		}
	}
	if delta := count(string(errcode.AUTH004)) - before; delta != 1 {
		t.Fatalf("sampled audit rows = %d", delta)
	}
	ctx, cancel = context.WithTimeout(f.ctx, 30*time.Second)
	defer cancel()
	// The wait the throttle adds is the same for known and unknown names: both answers are held for one second.
	for _, account := range []string{"throttled-timing@example.test", apiAccount} {
		result, elapsed := f.timedLogin(ctx, nil, map[string]string{"account": account, "password": rand.Text()})
		expectThrottled(t, result, account)
		if elapsed < time.Second {
			t.Fatalf("throttled login for %s answered after %s", account, elapsed)
		}
	}
	// Failed passwords for the owner from another peer exhaust only that peer's budget.
	attacker := loopbackPeer("127.0.0.2")
	for i := range 9 {
		result, _ := f.timedLogin(ctx, attacker, map[string]string{"account": apiAccount, "password": rand.Text()})
		require(t, result.err)
		if result.status != http.StatusUnauthorized || i == 8 {
			expectThrottled(t, result, "targeted owner login")
		}
	}

	f.call(t, false, "POST", login, "", map[string]string{"account": apiAccount, "password": f.password}, 200, &server.MFAChallenge{})

	// Enough new sources to fill the account limiter table leave the owner able to log in from a source it has not used.
	f.floodOwnerLogins(t, 2200)
	owner := *f
	owner.management = &http.Client{Transport: loopbackPeer("127.0.0.3")}
	var challenge server.MFAChallenge
	owner.call(t, false, "POST", login, "", map[string]string{"account": apiAccount, "password": f.password}, 200, &challenge)
	// Token issuance used the previous available TOTP step.
	if delay := time.Until(time.Unix((f.step+2)*30, 0)); delay > 0 {
		time.Sleep(delay + 100*time.Millisecond)
	}
	owner.call(t, false, "POST", login+"/verify", "", map[string]string{
		"challengeToken": challenge.ChallengeToken, "totp": f.code(f.step + 3),
	}, 200, &server.SessionIssued{})
	f.step++
}

// floodOwnerLogins sends one wrong owner password from each of n new loopback sources. Each source adds two keys to
// the server's account limiter, so 2200 sources more than fill its 4096 keys.
func (f *apiFixture) floodOwnerLogins(t *testing.T, n int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(f.ctx, time.Minute)
	defer cancel()
	sources := make(chan string)
	results := make(chan apiResult, n)
	var workers sync.WaitGroup
	started := time.Now()
	for range 128 {
		workers.Go(func() {
			for source := range sources {
				result, _ := f.timedLogin(ctx, loopbackPeer(source), map[string]string{"account": apiAccount, "password": rand.Text()})
				results <- result
			}
		})
	}
	for i := range n {
		sources <- fmt.Sprintf("127.1.%d.%d", i/250, i%250+1)
	}
	close(sources)
	workers.Wait()
	close(results)
	statuses := map[int]int{}
	for result := range results {
		require(t, result.err)
		if result.status != http.StatusUnauthorized && result.status != http.StatusTooManyRequests {
			t.Fatalf("flooded owner login returned HTTP %d", result.status)
		}
		statuses[result.status]++
	}
	t.Logf("%d wrong owner passwords from new sources in %s: HTTP status counts %v", n, time.Since(started).Round(time.Millisecond), statuses)
}
