package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

func TestAcknowledgementWaitsForAcceptedEnvelopeToQuiesce(t *testing.T) {
	for i, test := range []struct {
		name, role, action, report string
		age                        time.Duration
		held                       bool
	}{
		{"accepted_apply_before_stop", "workload", "EnsureRevision", "Accepted", 61 * time.Second, false},
		{"accepted_apply_after_stop", "workload", "EnsureRevision", "Accepted", 76 * time.Second, true},
		{"no_ack_at_sixty_seconds", "workload", "EnsureRevision", "", 61 * time.Second, true},
		{"unknown_is_immediate", "workload", "EnsureRevision", "ResultUnknown", time.Second, true},
		{"accepted_build_before_stop", "builder", "RunBuild", "Accepted", 20*time.Minute + 43*time.Second, false},
		{"accepted_build_after_stop", "builder", "RunBuild", "Accepted", 20*time.Minute + 47*time.Second, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, worker := openWorkFixture(t)
			_, api := openFixture(t, API)
			n := createOperationFixture(t, ctx, api, byte(186+i), false, false)
			insertFixtureStep(t, ctx, worker, n, true)
			fence, err := worker.Acquire(ctx, fixtureStepKey(n))
			requireOK(t, err)
			var now time.Time
			requireOK(t, worker.pool.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now))
			signFixtureStepWithTTL(t, ctx, worker, fence, now.Add(-test.age), 40*time.Second, test.role, test.action)
			report := func(phase string) {
				requireOK(t, worker.InTenantTx(ctx, scopeA, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
					return fixtureNodeReceipt(ctx, tx, fence, phase, []byte(phase))
				}))
			}
			if test.report != "" {
				report(test.report)
			}
			if test.report != "ResultUnknown" {
				requireOK(t, worker.HoldUnacknowledged(ctx, n.OrganizationID))
			}
			requireOK(t, api.InTenantTx(ctx, scopeA, ports.ReadOnly, func(ctx context.Context, tx ports.TenantTx) error {
				op, err := tx.Operations().Get(ctx, n.OperationID)
				if err == nil && (op.Status.Reason == model.ReasonResultUnknown) != test.held {
					t.Errorf("status = %+v, want held=%t", op.Status, test.held)
				}
				return err
			}))
			if test.name == "accepted_apply_after_stop" {
				report("Completed")
				admin, err := pgx.Connect(ctx, fixtureDSN(t, "test_admin"))
				requireOK(t, err)
				defer func() { requireOK(t, admin.Close(context.WithoutCancel(ctx))) }()
				assertHeldReconciliation(t, ctx, admin, n.OperationID, "Prepare", 1, 1)
			}
		})
	}
}
