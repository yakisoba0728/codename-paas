//go:build integration

package postgres_test

import (
	"context"
	"crypto/rand"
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

	ctx, cancel := context.WithTimeout(f.ctx, 5*time.Second)
	defer cancel()
	results := make(chan apiResult, 9)
	body := map[string]string{"account": "locked-audit@example.test", "password": rand.Text()}
	// Each request uses a separate identifier so the per-account quota stays out of this check.
	for i := range cap(results) {
		input := map[string]string{"account": fmt.Sprintf("%d-%s", i, body["account"]), "password": body["password"]}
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
	known := f.send(ctx, false, "POST", "/api/v1/auth/login", "",
		map[string]string{"account": apiAccount, "password": body["password"]}, nil)
	require(t, known.err)
	var problem server.Problem
	require(t, json.Unmarshal(known.body, &problem))
	if known.status != http.StatusServiceUnavailable || problem.Code != string(errcode.PLATFORM002) ||
		!problem.Retryable || known.headers.Get("Retry-After") == "" {
		t.Fatalf("attributed login with blocked audit returned HTTP %d, code %s", known.status, problem.Code)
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
	var throttled int
	for i := range 144 {
		result := f.send(f.ctx, false, "POST", login, "", map[string]string{
			"account": fmt.Sprintf("absent-%d@example.test", i%16), "password": f.password,
		}, nil)
		require(t, result.err)
		switch result.status {
		case 401:
		case 429:
			throttled++
		default:
			t.Fatalf("fixture login returned %d", result.status)
		}
	}
	if delta := count(string(errcode.AUTH004)) - before; throttled < 100 || delta != 1 {
		t.Fatalf("throttled requests = %d, sampled audit rows = %d", throttled, delta)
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
