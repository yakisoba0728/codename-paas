package postgres

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/domain/plans/deploy"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

func checkAdoptionSerialization(t *testing.T, ctx context.Context, api *Store, admin *pgx.Conn,
	scope ports.TenantScope, session ports.HumanSession, evidence ports.TransitionAdoptionEvidence, adoption work.ID,
) {
	t.Helper()
	parent, app := evidence.Operation, evidence.Application
	runSQL := func(t *testing.T, sql string, args ...any) {
		t.Helper()
		_, err := admin.Exec(ctx, sql, args...)
		requireOK(t, err)
	}
	checkScope := func(t *testing.T, scope ports.TenantScope, app work.ID, allowAdoption bool, blocker work.ID) {
		t.Helper()
		err := api.InTenantTx(ctx, scope, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
			db := tx.(*tenantTx)
			if _, err := db.lockApplicationGeneration(ctx, app); err != nil {
				return err
			}
			return db.checkApplicationIdle(ctx, app, allowAdoption)
		})
		if blocker == (work.ID{}) {
			requirePlanSQL(t, err)
		} else if !errors.Is(err, errcode.RES002) || errcode.BlockingOperation(err) != blocker {
			t.Fatalf("application admission error %v, blocker %s, want %s", errors.Unwrap(err), errcode.BlockingOperation(err), blocker)
		}
	}
	check := func(t *testing.T, app work.ID, allowAdoption bool, blocker work.ID) {
		t.Helper()
		checkScope(t, scope, app, allowAdoption, blocker)
	}
	check(t, app, true, work.ID{})
	t.Run("WithoutSignedTransition", func(t *testing.T) {
		runSQL(t, "UPDATE codename.operation_steps SET completed_at=clock_timestamp() WHERE operation_id=$1", parent)
		t.Cleanup(func() {
			runSQL(t, "UPDATE codename.operation_steps SET completed_at=NULL WHERE operation_id=$1", parent)
		})
		check(t, app, true, parent)
	})
	t.Run("NonRollout", func(t *testing.T) {
		check(t, app, false, parent)
	})
	t.Run("PartialAdoption", func(t *testing.T) {
		extra := evidence
		extra.Resource = work.ID{77}
		seedAdoptionIntent(t, ctx, admin, extra, parent, 3, evidence.Fence)
		signAdoptionIntent(t, ctx, admin, scope.Ref().OrganizationID, parent, 3)
		t.Cleanup(func() {
			runSQL(t, "UPDATE codename.operation_steps SET completed_at=clock_timestamp() WHERE operation_id=$1 AND step_no=3", parent)
		})
		check(t, app, true, parent)
	})
	t.Run("OtherHoldReasons", func(t *testing.T) {
		t.Cleanup(func() { runSQL(t, "UPDATE codename.operations SET reason='result-unknown' WHERE id=$1", parent) })
		for _, reason := range []string{"cp-history-regressed", "risk-escalated", "policy-changed"} {
			runSQL(t, "UPDATE codename.operations SET reason=$2 WHERE id=$1", parent, reason)
			check(t, app, true, parent)
		}
	})
	t.Run("OtherIncident", func(t *testing.T) {
		other, err := (id.Random{}).New()
		requireOK(t, err)
		seedHeldAdoption(t, ctx, admin, scope, session, app, other)
		t.Cleanup(func() {
			runSQL(t, "UPDATE codename.transition_adoptions SET previous_operation_id=$2 WHERE adoption_operation_id=$1", adoption, parent)
			runSQL(t, "UPDATE codename.operations SET phase='Cancelled',reason=NULL,finished_at=clock_timestamp() WHERE id=$1", other)
		})
		runSQL(t, "UPDATE codename.transition_adoptions SET previous_operation_id=$2 WHERE adoption_operation_id=$1", adoption, other)
		check(t, app, true, parent)
	})
	t.Run("DifferentApp", func(t *testing.T) {
		otherApp, err := (id.Random{}).New()
		requireOK(t, err)
		other, err := (id.Random{}).New()
		requireOK(t, err)
		runSQL(t, `INSERT INTO codename.applications(org_id,project_id,environment_id,id,name,spec_digest,spec)
SELECT org_id,project_id,environment_id,$2,'adoption-other-app',spec_digest,spec FROM codename.applications WHERE id=$1`, app, otherApp)
		seedHeldAdoption(t, ctx, admin, scope, session, otherApp, other)
		seedAdoptionIntent(t, ctx, admin, evidence, other, 2, evidence.Fence)
		signAdoptionIntent(t, ctx, admin, scope.Ref().OrganizationID, other, 2)
		check(t, otherApp, true, other)
		check(t, app, true, work.ID{})
	})
	t.Run("DifferentOrganization", func(t *testing.T) {
		ref := scope.Ref()
		ref.OrganizationID = workID("00000000-0000-4000-8000-00000000000b")
		ref.ProjectID = workID(projectB)
		ref.EnvironmentID = workID("00000000-0000-4000-8000-0000000000b3")
		principal, err := model.NewSubject(model.SubjectID(workID("00000000-0000-4000-8000-0000000000b1")), model.SubjectHuman)
		requireOK(t, err)
		otherScope, err := model.NewTenantScope(principal, work.ScopeEnvironment, ref)
		requireOK(t, err)
		runSQL(t, `INSERT INTO codename.applications(org_id,project_id,environment_id,id,name,spec_digest,spec)
SELECT org_id,project_id,environment_id,$3,'adoption-same-app-id',spec_digest,spec FROM codename.applications WHERE (org_id,id)=($1,$2)`,
			ref.OrganizationID, workID("00000000-0000-4000-8000-0000000000b8"), app)
		seedHeldAdoption(t, ctx, admin, otherScope, session, app, parent)
		other := evidence
		other.Scope = ref
		other.Target = workID("00000000-0000-4000-8000-0000000000b5")
		seedAdoptionIntent(t, ctx, admin, other, parent, 2, evidence.Fence)
		signAdoptionIntent(t, ctx, admin, ref.OrganizationID, parent, 2)
		checkScope(t, otherScope, app, true, parent)
		check(t, app, true, work.ID{})
	})
	t.Run("ResolveHeld", func(t *testing.T) {
		err := api.InTenantTx(ctx, scope, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
			_, err := (DeploymentHolds{}).ResolveHeld(ctx, tx, ports.ScopedResource{
				Scope: scope.Ref(), Resource: work.ResourceRef{ID: parent},
			}, deploy.ResolveRequest{})
			return err
		})
		if !errors.Is(err, errcode.RES002) {
			t.Fatalf("resolve adopted hold: %v, want E-RES-002", errors.Unwrap(err))
		}
	})
	t.Run("SuccessorBlocksUntilCancelled", func(t *testing.T) {
		next, err := (id.Random{}).New()
		requireOK(t, err)
		seedHeldAdoption(t, ctx, admin, scope, session, app, next)
		runSQL(t, "UPDATE codename.operations SET phase='Queued',reason=NULL WHERE id=$1", next)
		check(t, app, true, next)
		runSQL(t, "UPDATE codename.operations SET phase='Cancelled',finished_at=clock_timestamp() WHERE id=$1", next)
		check(t, app, true, work.ID{})
	})
	t.Run("ConcurrentAdmission", func(t *testing.T) {
		checkConcurrentAdoptionAdmission(t, ctx, admin, scope, session, app)
	})
}

func checkConcurrentAdoptionAdmission(t *testing.T, ctx context.Context, admin *pgx.Conn, scope ports.TenantScope, human ports.HumanSession, app work.ID) {
	t.Helper()
	var ops, plans [2]work.ID
	var connections [2]*pgx.Conn
	for i := range ops {
		var err error
		connections[i], err = pgx.Connect(ctx, fixtureDSN(t, "test_admin"))
		requireOK(t, err)
		t.Cleanup(func() { requireOK(t, connections[i].Close(context.WithoutCancel(ctx))) })
		ops[i], err = (id.Random{}).New()
		requireOK(t, err)
		seedHeldAdoption(t, ctx, admin, scope, human, app, ops[i])
		err = admin.QueryRow(ctx, `UPDATE codename.operations SET phase='Cancelled',reason=NULL,finished_at=clock_timestamp()
WHERE (org_id,id)=($1,$2) RETURNING plan_id`, scope.Ref().OrganizationID, ops[i]).Scan(&plans[i])
		requireOK(t, err)
	}
	t.Cleanup(func() {
		_, err := admin.Exec(ctx, `UPDATE codename.operations SET phase='Cancelled',finished_at=clock_timestamp() WHERE id IN ($1,$2)`, ops[0], ops[1])
		requireOK(t, err)
	})
	// Use the real API role for the admission checks. Publish each fixture's
	// queued operation after its check to isolate the application row lock
	// from the organization locks normally taken during acceptance.
	first, second := make(chan error, 1), make(chan error, 1)
	firstAdmitted, commit := make(chan struct{}), make(chan struct{})
	var requests sync.WaitGroup
	defer func() {
		close(commit)
		requests.Wait()
	}()
	requests.Go(func() {
		first <- admitAdoptionFixture(ctx, connections[0], scope, app, ops[0], model.PlanID(plans[0]), func(uint32) {}, func() error {
			close(firstAdmitted)
			select {
			case <-commit:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
	})
	select {
	case <-firstAdmitted:
	case err := <-first:
		t.Fatalf("the first deployment failed before admission: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	pid := make(chan uint32, 1)
	requests.Go(func() {
		second <- admitAdoptionFixture(ctx, connections[1], scope, app, ops[1], model.PlanID(plans[1]), func(value uint32) { pid <- value }, func() error { return nil })
	})
	var backend uint32
	select {
	case backend = <-pid:
	case err := <-second:
		t.Fatalf("the second deployment failed before admission: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	waitForAdmissionLock(t, ctx, admin, int32(backend), second)
	commit <- struct{}{}
	requirePlanSQL(t, <-first)
	if err := <-second; !errors.Is(err, errcode.RES002) || errcode.BlockingOperation(err) != ops[0] {
		t.Fatalf("concurrent admission returned %v, want conflict with %s", err, ops[0])
	}
}

func admitAdoptionFixture(ctx context.Context, connection *pgx.Conn, scope ports.TenantScope, app, operation work.ID,
	plan model.PlanID, before func(uint32), after func() error,
) error {
	return pgx.BeginFunc(ctx, connection, func(raw pgx.Tx) error {
		if _, err := raw.Exec(ctx, `SET LOCAL search_path=pg_catalog,codename; SET LOCAL ROLE codename_api`); err != nil {
			return err
		}
		q := sqlgen.New(raw)
		ref := scope.Ref()
		if err := q.BindTenantScope(ctx, sqlgen.BindTenantScopeParams{OrgID: postgresID(ref.OrganizationID),
			SubjectID: postgresID(work.ID(scope.Subject().ID())), InstallationID: postgresID(ref.InstallationID)}); err != nil {
			return err
		}
		before(raw.Conn().PgConn().PID())
		db := tenantTx{raw: raw, queries: q, session: session{scope: scope}}
		if err := db.checkApplicationPlanIdle(ctx, app, plan, true); err != nil {
			return err
		}
		if _, err := raw.Exec(ctx, `RESET ROLE`); err != nil {
			return err
		}
		if _, err := raw.Exec(ctx, `UPDATE operations SET phase='Queued',finished_at=NULL WHERE (org_id,id)=($1,$2)`, ref.OrganizationID, operation); err != nil {
			return err
		}
		return after()
	})
}

func waitForAdmissionLock(t *testing.T, ctx context.Context, admin *pgx.Conn, pid int32, result <-chan error) {
	t.Helper()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		var waiting bool
		requireOK(t, admin.QueryRow(ctx, `SELECT cardinality(pg_blocking_pids($1))>0`, pid).Scan(&waiting))
		if waiting {
			return
		}
		select {
		case err := <-result:
			t.Fatalf("the second deployment completed before the application lock was released: %v", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-ticker.C:
		}
	}
}
