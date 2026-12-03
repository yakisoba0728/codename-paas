package postgres

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

const (
	environmentA = "00000000-0000-4000-8000-0000000000a3"
	applicationA = "00000000-0000-4000-8000-0000000000a8"
	subjectB     = "00000000-0000-4000-8000-0000000000b1"
)

// fixtureAdmin opens the fixture superuser in replica mode. Replica mode skips
// foreign keys and triggers, so a test writes only the rows its query reads;
// checks, unique keys and RLS for the application roles still apply.
func fixtureAdmin(t *testing.T, ctx context.Context) *pgx.Conn {
	t.Helper()
	admin, err := pgx.Connect(ctx, fixtureDSN(t, "test_admin"))
	requireOK(t, err)
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		requireOK(t, admin.Close(cleanup))
	})
	_, err = admin.Exec(ctx, "SET session_replication_role = replica")
	requireOK(t, err)
	return admin
}

func adminExec(t *testing.T, ctx context.Context, admin *pgx.Conn, sql string, args ...any) {
	t.Helper()
	_, err := admin.Exec(ctx, sql, args...)
	requireOK(t, err)
}

func humanScope(t *testing.T, subject, org string, installation work.ID) ports.TenantScope {
	t.Helper()
	actor, err := model.NewSubject(ports.SubjectID(workID(subject)), model.SubjectHuman)
	requireOK(t, err)
	scope, err := model.NewTenantScope(actor, work.ScopeOrganization, model.ScopeRef{
		InstallationID: installation, OrganizationID: workID(org),
	})
	requireOK(t, err)
	return scope
}

// A failed or panicking receipt callback must leave the pooled worker
// connection without organization, subject or installation scope.
func TestWorkStoreReceiptFailureClearsScope(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	t.Cleanup(cancel)
	store, err := OpenWorker(ctx, fixtureDSN(t, Worker), scopeA.Ref().InstallationID, 1, time.Minute)
	requireOK(t, err)
	t.Cleanup(store.Close)
	_, gateway := openFixture(t, Gateway)
	before := idleBackend(t, ctx, store)
	bound := func(ctx context.Context, tx ports.TenantTx) error {
		var installation, org string
		err := tx.(*tenantTx).raw.QueryRow(ctx,
			"SELECT current_setting('app.installation_id'), current_setting('app.org_id')").Scan(&installation, &org)
		if err == nil && (installation != scopeA.Ref().InstallationID.String() || org != orgA) {
			err = fmt.Errorf("receipt scope = %s/%s", installation, org)
		}
		return err
	}
	requireOK(t, gateway.InsertReceipt(ctx, scopeA.Ref().OrganizationID, []byte("scope reuse report")))

	_, err = store.WithReceipt(ctx, scopeA, func(ctx context.Context, tx ports.TenantTx, _ []byte) error {
		if err := bound(ctx, tx); err != nil {
			return err
		}
		return errcode.PLATFORM002
	})
	wantError(t, err, errcode.PLATFORM002)
	requireSameBackend(t, ctx, store, before)

	sentinel := errors.New("receipt callback panics")
	func() {
		defer func() {
			recovered := recover()
			if err, ok := recovered.(error); !ok || !errors.Is(err, sentinel) {
				t.Fatalf("panic = %v, want %v", recovered, sentinel)
			}
		}()
		_, _ = store.WithReceipt(ctx, scopeA, func(context.Context, ports.TenantTx, []byte) error { panic(sentinel) })
	}()
	requireSameBackend(t, ctx, store, before)

	processed, err := store.WithReceipt(ctx, scopeA, func(ctx context.Context, tx ports.TenantTx, _ []byte) error {
		return bound(ctx, tx)
	})
	requireOK(t, err)
	if !processed {
		t.Fatal("the frame was not kept for a retry after the failed and panicking callbacks")
	}
	requireSameBackend(t, ctx, store, before)
}

// The admin gate of ReadReleaseApproval is evaluated apart from the approval
// rows, so every way of losing admin rights must still hide the approval.
func TestReleaseApprovalsAdminGate(t *testing.T) {
	ctx, store := openFixture(t, API)
	admin := fixtureAdmin(t, ctx)
	plan, approval := mustID("00000000-0000-4000-8000-0000000000e7"), workID("00000000-0000-4000-8000-0000000000e8")
	org, user := mustID(orgA), mustID(subjectA)
	var revoked, disabled *time.Time
	requireOK(t, admin.QueryRow(ctx, `SELECT m.revoked_at, u.disabled_at FROM codename.memberships m
		JOIN codename.users u ON u.id = m.user_id WHERE m.org_id = $1 AND m.user_id = $2`, org, user).Scan(&revoked, &disabled))
	restore := func(ctx context.Context) error {
		_, err := admin.Exec(ctx, "UPDATE codename.memberships SET revoked_at = $3 WHERE org_id = $1 AND user_id = $2",
			org, user, revoked)
		if err == nil {
			_, err = admin.Exec(ctx, "UPDATE codename.users SET disabled_at = $2 WHERE id = $1", user, disabled)
		}
		return err
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		requireOK(t, restore(cleanup))
		_, err := admin.Exec(cleanup, "DELETE FROM codename.approvals WHERE org_id = $1 AND plan_id = $2", org, plan)
		requireOK(t, err)
		_, err = admin.Exec(cleanup, "DELETE FROM codename.change_plans WHERE org_id = $1 AND id = $2", org, plan)
		requireOK(t, err)
	})
	adminExec(t, ctx, admin, `INSERT INTO codename.change_plans (org_id,id,project_id,environment_id,actor_id,actor_kind,
		action,subject_kind,subject_id,input_digest,diff_digest,plan_digest,typed_input,sanitized_diff,base_generation,
		base_policy_generation,trust_generation,risk_level,impact,change_count,phase,expires_at)
		SELECT $1,$2,$3,$4,$5,'human','planAppDeploy','application',$6,d,d,d,'{}','[]',1,1,1,'change','rolling',1,
			'Ready',now()+interval '15 minutes'
		FROM (SELECT decode(repeat('cd',32),'hex') AS d) digest`,
		org, plan, mustID(projectA), mustID(environmentA), user, mustID(applicationA))
	adminExec(t, ctx, admin, `INSERT INTO codename.approvals (org_id,id,plan_id,plan_digest,phase,expires_at)
		VALUES ($1,$2,$3,decode(repeat('cd',32),'hex'),'Pending',now()+interval '15 minutes')`,
		org, postgresID(approval), plan)
	visible := func(scope ports.TenantScope) int {
		t.Helper()
		rows, err := store.ReleaseApprovals(ctx, ports.ReleaseQuery{Scope: scope, ID: approval, Limit: 10, AsOf: time.Now()})
		requireOK(t, err)
		return len(rows)
	}
	if revoked != nil || disabled != nil || visible(scopeA) != 1 {
		t.Fatal("the fixture admin does not see the pending approval")
	}
	revoke := func() {
		adminExec(t, ctx, admin, "UPDATE codename.memberships SET revoked_at = now() WHERE org_id = $1 AND user_id = $2", org, user)
	}
	disable := func() { adminExec(t, ctx, admin, "UPDATE codename.users SET disabled_at = now() WHERE id = $1", user) }
	cases := []struct {
		name  string
		scope ports.TenantScope
		setup func()
	}{
		{"another installation", humanScope(t, subjectA, orgA, work.ID{0: 0xee, 6: 0x40, 8: 0x80}), func() {}},
		{"no membership", humanScope(t, subjectB, orgA, scopeA.Ref().InstallationID), func() {}},
		{"revoked membership", scopeA, revoke},
		{"disabled user", scopeA, disable},
	}
	for _, c := range cases {
		c.setup()
		if got := visible(c.scope); got != 0 {
			t.Fatalf("%s: %d approvals visible", c.name, got)
		}
		requireOK(t, restore(ctx))
	}
	if got := visible(scopeA); got != 1 {
		t.Fatalf("restored admin sees %d approvals, want 1", got)
	}
}

// VerifyRolloutRelease reads the release named by the operation. A missing or
// NULL reference finds nothing, and a replaced reference or generation is read
// as committed.
func TestVerifyRolloutReleaseFollowsOperation(t *testing.T) {
	ctx, store := openFixture(t, API)
	admin := fixtureAdmin(t, ctx)
	org, project, environment, app := mustID(orgA), mustID(projectA), mustID(environmentA), mustID(applicationA)
	id := func(last byte) work.ID { return work.ID{0: 0xe1, 6: 0x40, 8: 0x80, 15: last} }
	first, second, linked, unlinked := id(1), id(2), id(3), id(4)
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_, err := admin.Exec(cleanup, "DELETE FROM codename.operations WHERE org_id = $1 AND id = ANY($2)",
			org, []pgtype.UUID{postgresID(linked), postgresID(unlinked)})
		requireOK(t, err)
		_, err = admin.Exec(cleanup, "DELETE FROM codename.releases WHERE org_id = $1 AND id = ANY($2)",
			org, []pgtype.UUID{postgresID(first), postgresID(second)})
		requireOK(t, err)
	})
	for _, release := range []struct {
		id         work.ID
		generation int64
	}{{first, 7}, {second, 8}} {
		adminExec(t, ctx, admin, `INSERT INTO codename.releases (org_id,project_id,environment_id,application_id,id,
			revision_id,generation,observed_generation,phase) VALUES ($1,$2,$3,$4,$5,$6,$7,0,'Pending')`,
			org, project, environment, app, postgresID(release.id), postgresID(id(9)), release.generation)
	}
	for _, operation := range []struct {
		id, plan work.ID
		release  *work.ID
	}{{linked, id(5), &first}, {unlinked, id(6), nil}} {
		var release any
		if operation.release != nil {
			release = postgresID(*operation.release)
		}
		adminExec(t, ctx, admin, `INSERT INTO codename.operations (org_id,id,project_id,environment_id,plan_id,plan_digest,
			actor_id,subject_kind,subject_id,action,scope_kind,authority,authority_ref,trust_generation,policy_generation,release_id)
			VALUES ($1,$2,$3,$4,$5,decode(repeat('cd',32),'hex'),$6,'application',$7,'planAppDeploy','environment',
				'managed',$6,1,1,$8)`,
			org, postgresID(operation.id), project, environment, postgresID(operation.plan), mustID(subjectA), app, release)
	}
	verify := func(scope ports.TenantScope, params sqlgen.VerifyRolloutReleaseParams) (int64, error) {
		t.Helper()
		var generation int64
		err := store.InTenantTx(ctx, scope, ports.ReadOnly, func(ctx context.Context, tx ports.TenantTx) error {
			var err error
			generation, err = tx.(*tenantTx).queries.VerifyRolloutRelease(ctx, params)
			return err
		})
		return generation, err
	}
	params := func(operation work.ID, application string) sqlgen.VerifyRolloutReleaseParams {
		return sqlgen.VerifyRolloutReleaseParams{OrgID: org, ProjectID: project, EnvironmentID: environment,
			ApplicationID: mustID(application), ID: postgresID(operation)}
	}
	expect := func(name string, scope ports.TenantScope, args sqlgen.VerifyRolloutReleaseParams, want int64) {
		t.Helper()
		generation, err := verify(scope, args)
		switch {
		case want == 0 && !errors.Is(err, pgx.ErrNoRows):
			t.Fatalf("%s: generation %d, error %v; want no release", name, generation, err)
		case want != 0 && (err != nil || generation != want):
			t.Fatalf("%s: generation %d, error %v; want %d", name, generation, err, want)
		}
	}
	expect("linked release", scopeA, params(linked, applicationA), 7)
	expect("NULL release reference", scopeA, params(unlinked, applicationA), 0)
	expect("missing operation", scopeA, params(id(7), applicationA), 0)
	expect("another application", scopeA, params(linked, projectA), 0)
	expect("another organization", humanScope(t, subjectB, "00000000-0000-4000-8000-00000000000b", scopeA.Ref().InstallationID),
		params(linked, applicationA), 0)
	adminExec(t, ctx, admin, "UPDATE codename.operations SET release_id = $3 WHERE org_id = $1 AND id = $2",
		org, postgresID(linked), postgresID(second))
	expect("replaced release reference", scopeA, params(linked, applicationA), 8)
	adminExec(t, ctx, admin, "UPDATE codename.releases SET generation = 9 WHERE org_id = $1 AND id = $2", org, postgresID(second))
	expect("advanced release generation", scopeA, params(linked, applicationA), 9)
}
