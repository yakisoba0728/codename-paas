//go:build integration

package postgres_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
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
	fixture := *f
	fixture.management = &http.Client{Transport: f.management.Transport}
	result := fixture.send(ctx, false, "POST", "/api/v1/auth/login", "", map[string]string{
		"account": "invalid account", "password": "test",
	}, nil)
	require(t, result.err)
	var problem server.Problem
	require(t, json.Unmarshal(result.body, &problem))
	if result.status != http.StatusServiceUnavailable || problem.Code != string(errcode.PLATFORM002) ||
		!problem.Retryable || result.headers.Get("Retry-After") == "" {
		t.Fatalf("blocked audit returned HTTP %d, code %s", result.status, problem.Code)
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

	var challenge server.MFAChallenge
	f.call(t, false, "POST", login, "", map[string]string{"account": apiAccount, "password": f.password}, 200, &challenge)
	// Token issuance used the previous available TOTP step.
	if delay := time.Until(time.Unix((f.step+2)*30, 0)); delay > 0 {
		time.Sleep(delay + 100*time.Millisecond)
	}
	f.call(t, false, "POST", login+"/verify", "", map[string]string{
		"challengeToken": challenge.ChallengeToken, "totp": f.code(f.step + 3),
	}, 200, &server.SessionIssued{})
	f.step++
}
