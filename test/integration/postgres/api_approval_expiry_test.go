//go:build integration

package postgres_test

import (
	"context"
	"crypto/rand"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

// approvalExpiry drives one approved AI plan against database time (R6AB-002). The service clock stays a
// minute behind the database, so each refusal below can only come from the store's comparison at the
// transition itself.
type approvalExpiry struct {
	f          *apiFixture
	ctx        context.Context
	admin      *pgx.Conn
	backend    *postgres.IdentityStore
	store      *postgres.PlanStore
	service    *plans.Service
	scope      model.TenantScope
	item       plans.ApprovalItem
	planExpiry time.Time
}

func (f *apiFixture) checkApprovalDatabaseExpiry(t *testing.T, ctx context.Context, admin *pgx.Conn, backend *postgres.IdentityStore,
	store *postgres.PlanStore, service *plans.Service, scope model.TenantScope, item plans.ApprovalItem, clock *testClock) {
	t.Helper()
	e := approvalExpiry{f: f, ctx: ctx, admin: admin, backend: backend, store: store, service: service, scope: scope, item: item}
	var databaseNow time.Time
	require(t, admin.QueryRow(ctx, `SELECT clock_timestamp(), expires_at FROM codename.change_plans WHERE org_id = $1 AND id = $2`,
		f.org.String(), work.ID(item.PlanID).String()).Scan(&databaseNow, &e.planExpiry))
	if e.planExpiry.Before(databaseNow.Add(time.Minute)) || e.phase(t) != "Approved" {
		t.Fatal("fixture approval and plan must be live at database time")
	}
	saved := clock.now
	defer func() { clock.now = saved }()
	clock.now = databaseNow.Add(-time.Minute)

	t.Run("ApprovalExpiredAtDatabaseTime", func(t *testing.T) {
		e.setApprovalExpiry(t, e.admin, "clock_timestamp() - interval '1 second'")
		_, err := e.service.Apply(e.ctx, e.request(t))
		expectCode(t, err, errcode.APPROVAL001)
		e.requireUnconsumed(t)
	})
	t.Run("PlanExpiredAtDatabaseTime", func(t *testing.T) {
		e.restoreApprovalExpiry(t)
		e.checkPlanExpiry(t)
	})
	t.Run("ApprovalExpiresDuringLockWait", func(t *testing.T) {
		e.restoreApprovalExpiry(t)
		e.checkLockWaitExpiry(t, clock.now)
	})
	t.Run("ConcurrentApplyKeys", func(t *testing.T) {
		e.restoreApprovalExpiry(t)
		e.checkConcurrentKeys(t)
	})
}

func (e approvalExpiry) request(t *testing.T) plans.ApplyRequest {
	t.Helper()
	return plans.ApplyRequest{Scope: e.scope, RequestID: model.RequestID(newFixtureID(t)), PlanID: e.item.PlanID,
		IfMatch: plans.ETag(e.item.Digest), ApprovalID: e.item.ID, IdempotencyKey: rand.Text()}
}

func (e approvalExpiry) phase(t *testing.T) string {
	t.Helper()
	var phase string
	require(t, e.admin.QueryRow(e.ctx, `SELECT phase::text FROM codename.approvals WHERE org_id = $1 AND id = $2`,
		e.f.org.String(), e.item.ID.String()).Scan(&phase))
	return phase
}

func (e approvalExpiry) operations(t *testing.T) int {
	t.Helper()
	var count int
	require(t, e.admin.QueryRow(e.ctx, `SELECT count(*) FROM codename.operations WHERE org_id = $1 AND plan_id = $2`,
		e.f.org.String(), work.ID(e.item.PlanID).String()).Scan(&count))
	return count
}

func (e approvalExpiry) requireUnconsumed(t *testing.T) {
	t.Helper()
	if phase, count := e.phase(t), e.operations(t); phase != "Approved" || count != 0 {
		t.Fatalf("expired approval: phase %s, %d operations", phase, count)
	}
}

func (e approvalExpiry) setApprovalExpiry(t *testing.T, conn *pgx.Conn, expression string) time.Time {
	t.Helper()
	var expiry time.Time
	require(t, conn.QueryRow(e.ctx, `UPDATE codename.approvals SET expires_at = `+expression+`
WHERE org_id = $1 AND id = $2 AND phase = 'Approved' RETURNING expires_at`, e.f.org.String(), e.item.ID.String()).Scan(&expiry))
	return expiry
}

func (e approvalExpiry) restoreApprovalExpiry(t *testing.T) {
	t.Helper()
	tag, err := e.admin.Exec(e.ctx, `UPDATE codename.approvals SET expires_at = $3 WHERE org_id = $1 AND id = $2`,
		e.f.org.String(), e.item.ID.String(), e.planExpiry)
	require(t, err)
	if tag.RowsAffected() != 1 {
		t.Fatal("approval row disappeared")
	}
}

// The plan's expiry is part of its review digest, so the store transition is driven directly here. The
// plan is aged as a whole, since it must expire after it was created, and restored afterwards.
func (e approvalExpiry) checkPlanExpiry(t *testing.T) {
	t.Helper()
	plan := work.ID(e.item.PlanID).String()
	update := func(set string, args ...any) {
		tag, err := e.admin.Exec(e.ctx, `UPDATE codename.change_plans SET `+set+` WHERE org_id = $1 AND id = $2`,
			append([]any{e.f.org.String(), plan}, args...)...)
		require(t, err)
		if tag.RowsAffected() != 1 {
			t.Fatal("plan row disappeared")
		}
	}
	var created time.Time
	require(t, e.admin.QueryRow(e.ctx, `SELECT created_at FROM codename.change_plans WHERE org_id = $1 AND id = $2`,
		e.f.org.String(), plan).Scan(&created))
	update("created_at = clock_timestamp() - interval '1 hour', expires_at = clock_timestamp() - interval '1 second'")
	defer update("created_at = $3, expires_at = $4", created, e.planExpiry)
	err := e.backend.InTenantTx(e.ctx, e.scope, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
		rows, err := e.store.InTenant(tx)
		if err != nil {
			return err
		}
		return rows.ConsumeApproval(ctx, e.item.ID, e.item.PlanID)
	})
	expectCode(t, err, errcode.APPROVAL001)
	e.requireUnconsumed(t)
}

// waitBlocked returns once n backends wait on a lock held by hold, directly or queued behind one another,
// well inside the API pool's one-second lock timeout.
func waitBlocked(t *testing.T, ctx context.Context, hold pgx.Tx, n int) {
	t.Helper()
	deadline := time.Now().Add(600 * time.Millisecond)
	for {
		var blocked int
		require(t, hold.QueryRow(ctx, `WITH RECURSIVE waiting AS (SELECT DISTINCT pid FROM pg_locks WHERE NOT granted),
blocked(pid) AS (
	SELECT pid FROM waiting WHERE pg_backend_pid() = ANY(pg_blocking_pids(pid))
	UNION
	SELECT w.pid FROM waiting w JOIN blocked b ON b.pid = ANY(pg_blocking_pids(w.pid))
)
SELECT count(*) FROM blocked`).Scan(&blocked))
		if blocked >= n {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d of %d applies waited on the held lock", blocked, n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// The apply takes the AI apply counter row before it reads the approval. It starts and begins to wait while
// the approval is live; the approval expires during the wait, and the counter is released afterwards.
func (e approvalExpiry) checkLockWaitExpiry(t *testing.T, serviceNow time.Time) {
	t.Helper()
	second, err := pgx.Connect(e.ctx, e.admin.Config().ConnString())
	require(t, err)
	defer func() { _ = second.Close(e.ctx) }()
	hold, err := e.admin.Begin(e.ctx)
	require(t, err)
	defer func() { _ = hold.Rollback(e.ctx) }()
	_, err = hold.Exec(e.ctx, `INSERT INTO codename.rate_buckets AS b (org_id, principal_id, purpose, bucket_start, request_count)
VALUES ($1, $2, 'ai-apply', $3, 0)
ON CONFLICT (org_id, principal_id, purpose, bucket_start) DO UPDATE SET request_count = b.request_count`,
		e.f.org.String(), work.ID(e.scope.Subject().ID()).String(), serviceNow.Truncate(10*time.Minute))
	require(t, err)
	request := e.request(t)
	done := make(chan error, 1)
	go func() {
		_, err := e.service.Apply(e.ctx, request)
		done <- err
	}()
	waitBlocked(t, e.ctx, hold, 1)
	if e.phase(t) != "Approved" {
		t.Fatal("approval changed before the apply reached it")
	}
	expiry := e.setApprovalExpiry(t, second, "clock_timestamp() + interval '50 milliseconds'")
	for expired := false; !expired; {
		time.Sleep(10 * time.Millisecond)
		require(t, second.QueryRow(e.ctx, `SELECT clock_timestamp() > $1`, expiry).Scan(&expired))
	}
	require(t, hold.Rollback(e.ctx))
	expectCode(t, <-done, errcode.APPROVAL001)
	e.requireUnconsumed(t)
}

// Two applies under different idempotency keys queue behind the held plan row (the second also behind the
// first's session row); one is accepted and the other sees the applied plan, so the approval is spent once.
func (e approvalExpiry) checkConcurrentKeys(t *testing.T) {
	t.Helper()
	hold, err := e.admin.Begin(e.ctx)
	require(t, err)
	defer func() { _ = hold.Rollback(e.ctx) }()
	_, err = hold.Exec(e.ctx, `SELECT 1 FROM codename.change_plans WHERE org_id = $1 AND id = $2 FOR UPDATE`,
		e.f.org.String(), work.ID(e.item.PlanID).String())
	require(t, err)
	requests := []plans.ApplyRequest{e.request(t), e.request(t)}
	done := make(chan error, len(requests))
	for _, request := range requests {
		go func() {
			_, err := e.service.Apply(e.ctx, request)
			done <- err
		}()
	}
	waitBlocked(t, e.ctx, hold, len(requests))
	require(t, hold.Rollback(e.ctx))
	accepted, applied := 0, 0
	for range requests {
		switch err := <-done; {
		case err == nil:
			accepted++
		case errcode.Of(err) == errcode.PLAN005:
			applied++
		default:
			t.Errorf("concurrent apply: %v", err)
		}
	}
	if phase, count := e.phase(t), e.operations(t); accepted != 1 || applied != 1 || phase != "Consumed" || count != 1 {
		t.Fatalf("concurrent applies: %d accepted, %d saw the applied plan, approval %s, %d operations", accepted, applied, phase, count)
	}
}
