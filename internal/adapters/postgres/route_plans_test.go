package postgres

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/codename-dev/codename/internal/domain/plans"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/clock"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func TestRoutePlansInTenant(t *testing.T) {
	ctx, api := openFixture(t, API)
	ref := scopeA.Ref()
	ref.ProjectID, ref.EnvironmentID = workID(projectA), workID("00000000-0000-4000-8000-0000000000a3")
	scope, err := model.NewTenantScope(scopeA.Subject(), work.ScopeEnvironment, ref)
	requireOK(t, err)
	preserveRouteDispatchSchedule(t, ctx, ref.OrganizationID)
	group, app := seedRoutePlanInventory(t, ctx, api, scope)
	session := routePlanSession(t, ctx, api, scope)
	key := secretvalue.New([]byte("0123456789abcdef0123456789abcdef"))
	defer key.Destroy()
	backend, err := NewIdentityStore(api, ref.InstallationID, key)
	requireOK(t, err)
	_, probe := openFixture(t, API)
	var observed ports.PendingTXT
	allow := false
	config := EdgeConfiguration{RouteTXT: func(ctx context.Context, claim ports.HostClaim, token ports.PendingTXT, at time.Time) error {
		if !allow || claim.Host != "reviewed.example.test" || token != observed || !at.Before(token.ExpiresAt) {
			return errcode.ROUTE002
		}
		return probe.InTenantTx(ctx, scope, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
			db := tx.(*tenantTx)
			var locked bool
			if err := db.raw.QueryRow(ctx, `SELECT true FROM environments WHERE org_id=$1 AND project_id=$2 AND id=$3 FOR UPDATE NOWAIT`,
				db.org(), postgresID(ref.ProjectID), postgresID(ref.EnvironmentID)).Scan(&locked); err != nil {
				t.Errorf("DNS lookup ran while the environment was locked: %v", err)
			}
			return nil
		})
	}}
	config.Plans = NewPlanStore(backend, config.Evaluate)
	service, err := plans.New(backend, config.Plans, config, backend, clock.Real{}, id.Random{},
		unusedStepUp{}, func(context.Context, ports.TenantTx, model.ChangePlan, work.Generation, int, secretvalue.Value) error {
			return errcode.APPROVAL001
		}, key)
	requireOK(t, err)
	ctx = backend.WithSession(ctx, session)
	const name = "rest-route-plan-test"
	target, err := config.Plans.ConfigurationTarget(ctx, scope, "planRouteSet", name)
	requireOK(t, err)
	var input routeChangeInput
	input.Name, input.Spec.Host, input.Spec.Service, input.Spec.Port = name, "reviewed.example.test", name, "http"
	input.Spec.ApplicationRef = app
	input.Spec.Exposure.Mode, input.Spec.DNS.Mode, input.Spec.Routing.Mode = "edge", "manual", "single"
	input.Spec.Routing.GroupRefs = []work.ID{group}
	// The public SDK supplies the same lower-case field names used by the stored payload.
	wire := map[string]any{"name": name, "baseGeneration": 0, "spec": map[string]any{
		"host": input.Spec.Host, "applicationRef": app.String(), "service": name, "port": "http",
		"exposure": map[string]string{"mode": "edge"}, "dns": map[string]string{"mode": "manual"},
		"routing": map[string]any{"mode": "single", "groupRefs": []string{group.String()}},
	}}
	created, err := service.Create(ctx, plans.CreateRequest{Scope: scope, Target: target, RequestID: model.RequestID{11},
		Action: "planRouteSet", Input: wire, IdempotencyKey: "route-set-create-key"})
	requirePlanSQL(t, err)
	presentation, err := api.PlanDisplay(ctx, scope, created)
	requirePlanSQL(t, err)
	observed = presentation.OwnershipTXT
	if presentation.OwnershipHost != input.Spec.Host || observed.Value == "" {
		t.Fatal("route plan did not expose the pending ownership challenge")
	}
	apply := plans.ApplyRequest{Scope: scope, RequestID: model.RequestID{12}, PlanID: created.ID,
		IfMatch: plans.ETag(created.Digest), IdempotencyKey: "route-set-apply-key", Session: session}
	_, err = service.Apply(ctx, apply)
	wantError(t, err, errcode.ROUTE002)
	allow = true
	set, err := service.Apply(ctx, apply)
	requirePlanSQL(t, err)
	workerCtx, worker := openWorkFixture(t)
	assertRouteNotice(t, workerCtx, worker, scope, target, set.Operation.ID, "")
	deletion, err := service.Create(ctx, plans.CreateRequest{Scope: scope, Target: target, RequestID: model.RequestID{13},
		Action: "planRouteDelete", Input: map[string]int{"baseGeneration": 1}, IdempotencyKey: "route-delete-create-key"})
	requirePlanSQL(t, err)
	apply.PlanID, apply.IfMatch, apply.IdempotencyKey = deletion.ID, plans.ETag(deletion.Digest), "route-delete-apply-key"
	deleted, err := service.Apply(ctx, apply)
	requirePlanSQL(t, err)
	assertRouteNotice(t, workerCtx, worker, scope, target, deleted.Operation.ID, "delete")
}

func preserveRouteDispatchSchedule(t *testing.T, ctx context.Context, org work.ID) {
	t.Helper()
	admin, err := pgx.Connect(ctx, fixtureDSN(t, "test_admin"))
	requireOK(t, err)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		requireOK(t, admin.Close(ctx))
	})
	var previous time.Time
	err = admin.QueryRow(ctx, `SELECT next_check_at FROM codename.dispatch_organizations WHERE org_id=$1`, postgresID(org)).Scan(&previous)
	if !errors.Is(err, pgx.ErrNoRows) {
		requireOK(t, err)
	}
	hadSchedule := err == nil
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if hadSchedule {
			_, err := admin.Exec(ctx, `UPDATE codename.dispatch_organizations SET next_check_at=$2 WHERE org_id=$1`,
				postgresID(org), previous)
			requireOK(t, err)
			return
		}
		_, err := admin.Exec(ctx, `DELETE FROM codename.dispatch_organizations WHERE org_id=$1`, postgresID(org))
		requireOK(t, err)
	})
}

func routePlanSession(t *testing.T, ctx context.Context, api *Store, scope ports.TenantScope) ports.HumanSession {
	t.Helper()
	sessionID, err := (id.Random{}).New()
	requireOK(t, err)
	session := ports.HumanSession{ID: sessionID, Subject: scope.Subject().ID(), ExpiresAt: time.Now().Add(time.Hour)}
	mac := sha256.Sum256(sessionID[:])
	requirePlanSQL(t, api.inTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT set_config('app.subject_id',$1,true)", work.ID(session.Subject).String()); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO human_sessions (id,user_id,session_mac,credential_generation,trust_generation,
			authenticated_at,recent_mfa_at,last_seen_at,expires_at) VALUES ($1,$2,$3,1,1,now(),now(),now(),$4)`,
			postgresID(sessionID), postgresID(work.ID(session.Subject)), mac[:], session.ExpiresAt)
		return err
	}))
	return session
}

func seedRoutePlanInventory(t *testing.T, ctx context.Context, api *Store, scope ports.TenantScope) (work.ID, work.ID) {
	t.Helper()
	ref := scope.Ref()
	ids := make([]work.ID, 6)
	for i := range ids {
		var err error
		ids[i], err = (id.Random{}).New()
		requireOK(t, err)
	}
	group, service, app, placement, edge, target := ids[0], ids[1], ids[2], ids[3], ids[4], ids[5]
	requirePlanSQL(t, api.InTenantTx(ctx, scope, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
		db := tx.(*tenantTx)
		p, e := postgresID(ref.ProjectID), postgresID(ref.EnvironmentID)
		for _, statement := range []struct {
			query string
			args  []any
		}{
			{"INSERT INTO servers(org_id,id,name,roles,network_provider) VALUES($1,$2,'rest-route-plan-edge','{edge}','byo')", []any{db.org(), postgresID(edge)}},
			{"INSERT INTO targets(org_id,id,runtime,server_id) VALUES($1,$2,'docker',$3)", []any{db.org(), postgresID(target), postgresID(edge)}},
			{"INSERT INTO placement_groups(org_id,id,name,runtime,edge_server_id) VALUES($1,$2,'rest-route-plan-test','docker',$3)", []any{db.org(), postgresID(group), postgresID(edge)}},
			{"INSERT INTO placement_group_targets(org_id,group_id,target_id,runtime) VALUES($1,$2,$3,'docker')", []any{db.org(), postgresID(group), postgresID(target)}},
			{"INSERT INTO placement_group_grants VALUES($1,$2,$3,$4)", []any{db.org(), p, e, postgresID(group)}},
			{"INSERT INTO applications(org_id,project_id,environment_id,id,name,spec_digest,spec) VALUES($1,$2,$3,$4,'rest-route-plan-test',sha256('{}'::bytea),'{}')", []any{db.org(), p, e, postgresID(app)}},
			{`INSERT INTO services(org_id,project_id,environment_id,application_id,id,name,availability,spec)
			 VALUES($1,$2,$3,$4,$5,'rest-route-plan-test','replicated','{"ports":[{"name":"http","protocol":"http","port":8080}]}')`, []any{db.org(), p, e, postgresID(app), postgresID(service)}},
			{`INSERT INTO placements(org_id,project_id,environment_id,application_id,id,service_id,group_id,name,desired_replicas)
			 VALUES($1,$2,$3,$4,$5,$6,$7,'rest-route-plan-test',1)`, []any{db.org(), p, e, postgresID(app), postgresID(placement), postgresID(service), postgresID(group)}},
		} {
			if _, err := db.raw.Exec(ctx, statement.query, statement.args...); err != nil {
				return err
			}
		}
		return nil
	}))
	return group, app
}

func assertRouteNotice(t *testing.T, ctx context.Context, worker *Store, scope ports.TenantScope, route work.ID, op model.OperationID, change string) {
	t.Helper()
	org := scope.Ref().OrganizationID
	var outbox pgtype.UUID
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if !outbox.Valid {
			return
		}
		requirePlanSQL(t, worker.inWorkerTx(ctx, org, func(_ pgx.Tx, queries *sqlgen.Queries) error {
			_, err := queries.PublishNotice(ctx, sqlgen.PublishNoticeParams{OrgID: postgresID(org), OutboxID: outbox})
			return err
		}))
	})
	requirePlanSQL(t, worker.inWorkerTx(ctx, org, func(tx pgx.Tx, _ *sqlgen.Queries) error {
		var notice, pending string
		err := tx.QueryRow(ctx, `SELECT outbox.id, outbox.event_kind, coalesce(r.pending_change,'') FROM outbox
			JOIN routes r ON r.org_id=outbox.org_id
			WHERE outbox.org_id=$1 AND outbox.operation_id=$2 AND r.id=$3 AND outbox.payload='{"step_no":1}'`,
			postgresID(scope.Ref().OrganizationID), postgresID(work.ID(op)), postgresID(route)).Scan(&outbox, &notice, &pending)
		if err == nil && (notice != "operation.step" || pending != change) {
			t.Fatalf("unexpected route dispatch: %s, %s", notice, pending)
		}
		return err
	}))
}
