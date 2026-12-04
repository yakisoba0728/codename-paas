package postgres

import (
	"context"
	"fmt"
	"testing"
	"time"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/jackc/pgx/v5"
)

func TestBuildFailureRecordUsesActionPhaseAndCode(t *testing.T) {
	for _, tc := range []struct {
		action       string
		completed    bool
		code         errcode.Code
		class, event string
	}{
		{"RunBuild", true, errcode.BUILD001, "user_build", "E-BUILD-001"},
		{"RunBuild", true, errcode.BUILD002, "resource", "E-BUILD-002"},
		{"RunBuild", true, errcode.RUN001, "platform_build", ""},
		{"RunBuild", false, errcode.RUN001, "platform_build", ""},
		{"RunBuild", true, errcode.PLATFORM001, "platform_build", ""},
		{"RunBuild", false, errcode.BUILD001, "platform_build", ""},
		{"DeliverSecret", true, errcode.BUILD002, "platform_build", ""},
		{"RunBuild", true, "E-OTHER-001", "platform_build", ""},
	} {
		class, event := buildFailureRecord(tc.action, tc.completed, tc.code)
		if class != tc.class || event != tc.event {
			t.Fatalf("receipt %s/%t/%s recorded %s %q, want %s %q", tc.action, tc.completed, tc.code, class, event, tc.class, tc.event)
		}
	}
}

func TestRunBuildReceiptSettlement(t *testing.T) {
	ctx, worker := openWorkFixture(t)
	_, api := openFixture(t, API)
	for i, tc := range []struct {
		name                  string
		outcome               runtime.Outcome
		code                  errcode.Code
		phase, failure, event string
		events                int
	}{
		{"build failure", runtime.OutcomeObserved, errcode.BUILD001, "Failed", "user_build", "E-BUILD-001", 1},
		{"build limit", runtime.OutcomeObserved, errcode.BUILD002, "Failed", "resource", "E-BUILD-002", 1},
		{"historical failure", runtime.OutcomeObserved, errcode.RUN001, "Failed", "platform_build", "", 0},
		{"input rejection", runtime.OutcomeRejected, errcode.RUN001, "Failed", "platform_build", "", 0},
		{"platform failure", runtime.OutcomeObserved, errcode.PLATFORM001, "Failed", "platform_build", "", 0},
		{"interruption", runtime.OutcomeObserved, errcode.RUN002, "Queued", "", "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			notice := createOperationFixture(t, ctx, api, byte(200+i), false, false)
			notice.Step = work.BuildStepStart
			key := fixtureStepKey(notice)
			insertFixtureStep(t, ctx, worker, notice, true)
			fence, err := worker.Acquire(ctx, key)
			requireOK(t, err)
			signFixtureStepAction(t, ctx, worker, fence, time.Now(), "builder", "RunBuild")
			receipt := ports.StepReceipt{WorkDigest: fence.WorkDigest, Result: runtime.Receipt{Outcome: tc.outcome, Code: string(tc.code)}}
			apply := func() error {
				return worker.inWorkerTx(ctx, key.OrganizationID, func(raw pgx.Tx, queries *sqlgen.Queries) error {
					tx := tenantTx{raw: raw, queries: queries}
					handled, err := tx.finishBuildReceipt(ctx, key, fence, receipt)
					if !handled {
						return fmt.Errorf("signed RunBuild receipt was skipped: %w", err)
					}
					return err
				})
			}
			requireOK(t, apply())
			wantError(t, apply(), ErrFenceLost)
			phase, failure, event, events := recordedFixtureBuildFailure(t, ctx, api, key)
			if phase != tc.phase || failure != tc.failure || event != tc.event || events != tc.events {
				t.Fatalf("operation %s/%q, %d event(s) with reason %q; want %s/%q, %d with %q", phase, failure, events, event, tc.phase, tc.failure, tc.events, tc.event)
			}
		})
	}
}

func recordedFixtureBuildFailure(t *testing.T, ctx context.Context, api *Store, key ports.StepKey) (phase, failure, event string, events int) {
	t.Helper()
	requireOK(t, api.InTenantTx(ctx, scopeA, ports.ReadOnly, func(ctx context.Context, tx ports.TenantTx) error {
		return tx.(*tenantTx).raw.QueryRow(ctx, `
SELECT phase, coalesce(failure_class, ''),
    (SELECT coalesce(max(payload->'data'->>'reason'), '') FROM domain_events WHERE org_id=$1 AND source='/api/v1/operations/'||$2::uuid::text),
    (SELECT count(*) FROM domain_events WHERE org_id=$1 AND source='/api/v1/operations/'||$2::uuid::text)
FROM operations WHERE org_id=$1 AND id=$2`, postgresID(key.OrganizationID), postgresID(work.ID(key.OperationID))).Scan(&phase, &failure, &event, &events)
	}))
	return phase, failure, event, events
}
