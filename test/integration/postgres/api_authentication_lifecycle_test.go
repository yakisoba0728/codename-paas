//go:build integration

package postgres_test

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/jackc/pgx/v5"
)

type authenticationRun struct {
	id, started string
}

func (f *apiFixture) checkAuthenticationSummaryLifecycle(t *testing.T, admin *pgx.Conn, installation work.ID,
	token server.TokenIssued, launch func(*testing.T) func(apiExit) string) {
	t.Helper()
	install := installation.String()
	tokenID := work.ID(token.Metadata.Uid).String()
	_, err := admin.Exec(f.ctx, "UPDATE codename.api_tokens SET revoked_at=now() WHERE org_id=$1 AND id=$2", f.org.String(), tokenID)
	require(t, err)
	path := "/api/v1/organizations/" + f.org.String() + "/audit"
	start := func(t *testing.T) (authenticationRun, func(apiExit) string) {
		t.Helper()
		f.management.CloseIdleConnections()
		stop := launch(t)
		f.waitReady(t)
		var run authenticationRun
		require(t, admin.QueryRow(f.ctx, `
SELECT request_id::text, safe_fields->>'startedAt' FROM codename.installation_audit
WHERE installation_id=$1 AND action='authenticationSummaryStarted' ORDER BY id DESC LIMIT 1`, install).Scan(&run.id, &run.started))
		return run, stop
	}

	t.Run("RevokedAuditLockKeeps401", func(t *testing.T) {
		_, stop := start(t)
		tx, err := admin.Begin(f.ctx)
		require(t, err)
		defer func() { _ = tx.Rollback(f.ctx) }()
		_, err = tx.Exec(f.ctx, "LOCK TABLE codename.audit_events IN ACCESS EXCLUSIVE MODE")
		require(t, err)

		result := f.send(f.ctx, false, http.MethodGet, path, token.Token, nil, nil)
		require(t, result.err)
		var problem server.Problem
		require(t, json.Unmarshal(result.body, &problem))
		if result.status != http.StatusUnauthorized || problem.Code != string(errcode.AUTH001) ||
			len(result.headers.Values("Retry-After")) != 0 {
			t.Fatalf("locked audit returned HTTP %d, code %s, Retry-After %q",
				result.status, problem.Code, result.headers.Values("Retry-After"))
		}

		require(t, tx.Rollback(f.ctx))
		for line := range strings.SplitSeq(stop(exitDrained), "\n") {
			if strings.Contains(line, "first authentication failure audit could not be written") &&
				strings.Contains(line, " codename_authentication_audit_dropped_total=1 ") {
				return
			}
		}
		t.Fatal("locked audit failure did not increment the drop counter")
	})
	t.Run("RevokedFirstSurvivesSIGKILL", func(t *testing.T) {
		stopped, kill := start(t)
		result := f.send(f.ctx, false, http.MethodGet, path, token.Token, nil, nil)
		require(t, result.err)
		if result.status != http.StatusUnauthorized {
			t.Fatalf("revoked token returned %d", result.status)
		}
		kill(exitKilled)
		restarted, stop := start(t)
		defer stop(exitDrained)
		f.checkSummaryLossMarker(t, admin, install, stopped, restarted, 1)
		var count int
		require(t, admin.QueryRow(f.ctx, `
SELECT count(*) FROM codename.audit_events
WHERE org_id=$1 AND request_id=$2 AND action='authenticationFailure'
AND subject_actor=$3 AND safe_fields->>'count'='1'`, f.org.String(), result.headers.Get("X-Request-Id"), tokenID).Scan(&count))
		if count != 1 {
			t.Fatal("first revoked event did not survive SIGKILL")
		}
	})
	t.Run("AnonymousWindowSIGKILL", func(t *testing.T) {
		stopped, kill := start(t)
		request := f.anonymousAuditRequest(t)
		f.checkAnonymousSummary(t, admin, install, request, stopped, false)
		kill(exitKilled)
		restarted, stop := start(t)
		defer stop(exitDrained)
		f.checkSummaryLossMarker(t, admin, install, stopped, restarted, 1)
	})
	t.Run("SIGTERMDrainsBeforeStop", func(t *testing.T) {
		stopped, stop := start(t)
		request := f.anonymousAuditRequest(t)
		stop(exitDrained)
		f.checkAnonymousSummary(t, admin, install, request, stopped, true)
		restarted, stop := start(t)
		defer stop(exitDrained)
		f.checkSummaryLossMarker(t, admin, install, stopped, restarted, 0)
		var losses int
		require(t, admin.QueryRow(f.ctx, `
SELECT count(*) FROM codename.installation_audit WHERE installation_id=$1 AND action='authenticationSummaryLossPossible'`, install).Scan(&losses))
		if losses != 2 {
			t.Fatalf("expected one loss marker per SIGKILL, got %d", losses)
		}
	})
	t.Run("ForcedCloseLeavesLossMarker", func(t *testing.T) {
		stopped, stop := start(t)
		f.holdRequest(t)
		stop(exitForced)
		var stops int
		require(t, admin.QueryRow(f.ctx, `
SELECT count(*) FROM codename.installation_audit
WHERE installation_id=$1 AND request_id=$2 AND action='authenticationSummaryStopped'`, install, stopped.id).Scan(&stops))
		if stops != 0 {
			t.Fatal("a forced close recorded a clean authentication summary stop")
		}
		restarted, stop := start(t)
		defer stop(exitDrained)
		f.checkSummaryLossMarker(t, admin, install, stopped, restarted, 1)
	})
}

// holdRequest leaves a management request waiting for its body, so shutdown cannot drain it.
func (f *apiFixture) holdRequest(t *testing.T) {
	t.Helper()
	host := strings.TrimPrefix(f.origin, "http://")
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	conn, err := testkit.LoopbackDialer(netip.MustParseAddr("127.0.0.1"))(ctx, "tcp", host)
	require(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	require(t, conn.SetDeadline(time.Now().Add(3*time.Second)))
	_, err = io.WriteString(conn, "POST /api/v1/auth/login HTTP/1.1\r\nHost: "+host+
		"\r\nContent-Type: application/json\r\nContent-Length: 64\r\nExpect: 100-continue\r\n\r\n")
	require(t, err)
	status, err := bufio.NewReader(conn).ReadString('\n')
	require(t, err)
	if !strings.HasPrefix(status, "HTTP/1.1 100 ") {
		t.Fatalf("the login handler did not start reading its body: %q", status)
	}
}

func (f *apiFixture) anonymousAuditRequest(t *testing.T) string {
	t.Helper()
	result := f.send(f.ctx, false, http.MethodGet, "/api/v1/auth/session", "", nil, nil)
	require(t, result.err)
	if result.status != http.StatusUnauthorized {
		t.Fatalf("anonymous session returned %d", result.status)
	}
	return result.headers.Get("X-Request-Id")
}

func (f *apiFixture) checkSummaryLossMarker(t *testing.T, admin *pgx.Conn, install string, previous, current authenticationRun, want int) {
	t.Helper()
	var got int
	require(t, admin.QueryRow(f.ctx, `
SELECT count(*) FROM codename.installation_audit WHERE installation_id=$1 AND request_id=$2
  AND action='authenticationSummaryLossPossible' AND safe_fields->>'previousStartedAt'=$3 AND safe_fields->>'startedAt'=$4`,
		install, current.id, previous.started, current.started).Scan(&got))
	if got != want {
		t.Fatalf("expected %d authentication summary loss markers, got %d", want, got)
	}
}

func (f *apiFixture) checkAnonymousSummary(t *testing.T, admin *pgx.Conn, install, request string, run authenticationRun, drained bool) {
	t.Helper()
	var summary, stopped int64
	require(t, admin.QueryRow(f.ctx, `
SELECT coalesce(max(id) FILTER (WHERE request_id=$2 AND action='authenticationFailure' AND safe_fields->>'reason'='missing'), 0),
       coalesce(max(id) FILTER (WHERE request_id=$3 AND action='authenticationSummaryStopped'), 0)
FROM codename.installation_audit WHERE installation_id=$1`, install, request, run.id).Scan(&summary, &stopped))
	if drained && (summary == 0 || stopped <= summary) {
		t.Fatalf("expected summary before the shutdown event, got %d and %d", summary, stopped)
	}
	if !drained && (summary != 0 || stopped != 0) {
		t.Fatalf("the summary window was not open, got %d and %d", summary, stopped)
	}
}
