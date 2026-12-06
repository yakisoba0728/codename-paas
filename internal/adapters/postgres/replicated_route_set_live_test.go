package postgres

import (
	"context"
	"testing"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

func migratedAdapterTx(t *testing.T) (context.Context, pgx.Tx) {
	t.Helper()
	ctx := t.Context()
	conn, err := pgx.Connect(ctx, fixtureDSN(t, "test_admin"))
	requireOK(t, err)
	t.Cleanup(func() { requireOK(t, conn.Close(context.WithoutCancel(ctx))) })
	tx, err := conn.Begin(ctx)
	requireOK(t, err)
	t.Cleanup(func() { requireOK(t, tx.Rollback(context.WithoutCancel(ctx))) })
	_, err = tx.Exec(ctx, "SET LOCAL search_path = pg_catalog,codename,pg_temp")
	requireOK(t, err)
	return ctx, tx
}

func migratedAdapterExec(t *testing.T, ctx context.Context, tx pgx.Tx, query string, args ...any) {
	t.Helper()
	_, err := tx.Exec(ctx, query, args...)
	requireOK(t, err)
}

// The route planner, scale planner, and rollout approval must agree on the
// supported route set of a replicated Docker placement.
func TestReplicatedPlacementRefusesTunnelAndMultiRouteBeforeApproval(t *testing.T) {
	ctx, tx := migratedAdapterTx(t)
	ref := scopeA.Ref()
	org := postgresID(ref.OrganizationID)
	id := func(last byte) pgtype.UUID {
		return postgresID(work.ID{0: 0x75, 6: 0x40, 8: 0x80, 15: last})
	}
	app, service, group, placement := id(1), id(2), id(3), id(4)
	edge, target, providerSecret, version, account, tunnel := id(5), id(6), id(7), id(8), id(9), id(10)
	ref.ProjectID, ref.EnvironmentID = workID(projectA), workID(environmentA)
	scope, err := model.NewTenantScope(scopeA.Subject(), work.ScopeEnvironment, ref)
	requireOK(t, err)
	project, environment := postgresID(ref.ProjectID), postgresID(ref.EnvironmentID)
	seedReplicatedRouteSet(t, ctx, tx, []fixtureStatement{
		{`INSERT INTO applications (org_id,project_id,environment_id,id,name,spec_digest,spec)
VALUES ($1,$2,$3,$4,'replicated-route-check',sha256('replicated-route'),'{}')`, []any{org, project, environment, app}},
		{`INSERT INTO services (org_id,project_id,environment_id,application_id,id,name,availability,spec)
VALUES ($1,$2,$3,$4,$5,'web','replicated','{"ports":[{"name":"http","protocol":"http","port":8080}]}')`, []any{org, project, environment, app, service}},
		{`INSERT INTO servers (org_id,id,name,roles,network_provider) VALUES ($1,$2,'replicated-route-edge','{edge}','byo')`, []any{org, edge}},
		{`INSERT INTO targets (org_id,id,server_id,runtime) VALUES ($1,$2,$3,'docker')`, []any{org, target, edge}},
		{`INSERT INTO placement_groups (org_id,id,name,runtime,edge_server_id) VALUES ($1,$2,'replicated-route-group','docker',$3)`, []any{org, group, edge}},
		{`INSERT INTO placement_group_targets (org_id,group_id,target_id,runtime) VALUES ($1,$2,$3,'docker')`, []any{org, group, target}},
		{`INSERT INTO placement_group_grants (org_id,project_id,environment_id,group_id) VALUES ($1,$2,$3,$4)`, []any{org, project, environment, group}},
		{`INSERT INTO placements (org_id,project_id,environment_id,application_id,id,service_id,group_id,name,desired_replicas)
VALUES ($1,$2,$3,$4,$5,$6,$7,'primary',2)`, []any{org, project, environment, app, placement, service, group}},
		{`INSERT INTO secret_refs (org_id,id,secret_key,delivery_mode) VALUES ($1,$2,'ROUTE_SET_PROVIDER','file')`, []any{org, providerSecret}},
		{`INSERT INTO secret_versions (org_id,secret_id,id,version_no,purpose) VALUES ($1,$2,$3,1,'provider-cloudflare')`, []any{org, providerSecret, version}},
		{`INSERT INTO provider_accounts (org_id,id,name,provider_type,provider_account_id,credential_version_id,active,scope_verified_at)
VALUES ($1,$2,'replicated-route-provider','cloudflare','fixture',$3,true,now())`, []any{org, account, version}},
		{`INSERT INTO tunnels (org_id,id,group_id,account_id,remote_id,observed_generation,phase)
VALUES ($1,$2,$3,$4,$5,1,'Connected')`, []any{org, tunnel, group, account, id(11)}},
	})
	first, second := id(20), id(21)
	insertEdge := func(route pgtype.UUID, name, host string) {
		t.Helper()
		migratedAdapterExec(t, ctx, tx, `INSERT INTO routes
    (org_id,project_id,environment_id,application_id,service_id,id,name,host,port_name,exposure_mode,dns_mode,routing_mode,selected_group_id)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'http','edge','manual','single',$9)`, org, project, environment, app, service, route, name, host, group)
		migratedAdapterExec(t, ctx, tx, `INSERT INTO host_reservations (host,installation_id,org_id,route_id,reservation_kind,reservation_generation)
VALUES ($1,$2,$3,$4,'route',1)`, host, postgresID(ref.InstallationID), org, route)
		migratedAdapterExec(t, ctx, tx, "SET CONSTRAINTS ALL IMMEDIATE")
		migratedAdapterExec(t, ctx, tx, "SET CONSTRAINTS ALL DEFERRED")
	}
	insertEdge(first, "route-set-first", "first.route-set.example.test")
	q := sqlgen.New(tx)
	requireOK(t, q.BindTenantScope(ctx, sqlgen.BindTenantScopeParams{OrgID: org,
		SubjectID: postgresID(work.ID(scopeA.Subject().ID())), InstallationID: postgresID(ref.InstallationID)}))
	db := &tenantTx{raw: tx, queries: q, session: session{scope: scope}}
	asAPI := func(check func()) {
		t.Helper()
		migratedAdapterExec(t, ctx, tx, "SET LOCAL ROLE codename_api")
		check()
		migratedAdapterExec(t, ctx, tx, "RESET ROLE")
	}
	shifts := func() ([]dockerRouteShift, error) {
		return db.dockerRouteShifts(ctx, app, []pgtype.UUID{placement}, false)
	}
	scale := func() error { return db.requireReplicableRoutes(ctx, placement.Bytes) }
	firstPlan := routeSetFixtureInput(app.Bytes, group.Bytes, "route-set-first", "first.route-set.example.test")
	secondPlan := routeSetFixtureInput(app.Bytes, group.Bytes, "route-set-second", "second.route-set.example.test")
	tunnelID := work.ID(tunnel.Bytes)
	plan := func(route work.ID, input routeChangeInput) (routePlanState, error) {
		return reviewRouteSet(ctx, db, route, input, false)
	}
	asAPI(func() {
		got, err := shifts()
		requireOK(t, err)
		if len(got) != 1 || got[0].route != first {
			t.Fatalf("복제 배치의 단일 edge 라우트가 승인되지 않았습니다: %v", got)
		}
		requireOK(t, scale())
		_, err = plan(first.Bytes, firstPlan)
		requireOK(t, err)
		tunnelInput := firstPlan
		tunnelInput.Spec.Exposure.Mode, tunnelInput.Spec.Exposure.TunnelRef = "tunnel", &tunnelID
		_, err = plan(first.Bytes, tunnelInput)
		wantError(t, err, errcode.REQ006)
		_, err = plan(newRouteIdentity(ref, secondPlan.Name), secondPlan)
		wantError(t, err, errcode.REQ006)
	})
	insertEdge(second, "route-set-second", "second.route-set.example.test")
	asAPI(func() {
		_, err := shifts()
		wantError(t, err, errcode.REQ006)
		wantError(t, scale(), errcode.REQ006)
	})
	migratedAdapterExec(t, ctx, tx, `UPDATE placements SET desired_replicas=1 WHERE (org_id,id)=($1,$2)`, org, placement)
	migratedAdapterExec(t, ctx, tx, `UPDATE routes SET exposure_mode='tunnel',tunnel_id=$3,account_id=$4 WHERE (org_id,id)=($1,$2)`, org, second, tunnel, account)
	asAPI(func() {
		tunnelInput := secondPlan
		tunnelInput.Spec.Exposure.Mode, tunnelInput.Spec.Exposure.TunnelRef = "tunnel", &tunnelID
		state, err := plan(second.Bytes, tunnelInput)
		requireOK(t, err)
		if state.tunnel != tunnel || state.account != account {
			t.Fatalf("단일 복제 배치의 터널과 제공자 결속 = %v, %v", state.tunnel, state.account)
		}
		wrongAccount := work.ID(id(29).Bytes)
		tunnelInput.Spec.DNS.ProviderAccountRef = &wrongAccount
		_, err = plan(second.Bytes, tunnelInput)
		wantError(t, err, errcode.ROUTE002)
		missingTunnel := work.ID(id(30).Bytes)
		tunnelInput.Spec.Exposure.TunnelRef, tunnelInput.Spec.DNS.ProviderAccountRef = &missingTunnel, nil
		_, err = plan(second.Bytes, tunnelInput)
		wantError(t, err, errcode.RES001)
		tunnelInput.Spec.Exposure.TunnelRef, tunnelInput.Spec.DNS.Mode = &tunnelID, "managed"
		_, err = plan(second.Bytes, tunnelInput)
		wantError(t, err, errcode.ROUTE002)
		providerID := work.ID(account.Bytes)
		tunnelInput.Spec.DNS.ProviderAccountRef = &providerID
		_, err = plan(second.Bytes, tunnelInput)
		wantError(t, err, errcode.RES001)
		got, err := shifts()
		requireOK(t, err)
		if len(got) != 2 || got[1].route != second || got[1].tunnel != tunnel {
			t.Fatalf("단일 복제 배치에서 edge 및 tunnel 라우트를 읽지 못했습니다: %v", got)
		}
		wantError(t, scale(), errcode.REQ006)
	})
	migratedAdapterExec(t, ctx, tx, `UPDATE placement_groups SET edge_server_id=NULL WHERE (org_id,id)=($1,$2)`, org, group)
	asAPI(func() {
		_, err := plan(first.Bytes, firstPlan)
		wantError(t, err, errcode.RUN002)
		_, err = shifts()
		wantError(t, err, errcode.RUN002)
	})
	migratedAdapterExec(t, ctx, tx, `UPDATE placement_groups SET edge_server_id=$3 WHERE (org_id,id)=($1,$2)`, org, group, edge)
	migratedAdapterExec(t, ctx, tx, `DELETE FROM host_reservations WHERE (org_id,route_id)=($1,$2)`, org, first)
	migratedAdapterExec(t, ctx, tx, `DELETE FROM routes WHERE (org_id,id)=($1,$2)`, org, first)
	migratedAdapterExec(t, ctx, tx, `UPDATE placements SET desired_replicas=2 WHERE (org_id,id)=($1,$2)`, org, placement)
	asAPI(func() {
		_, err := shifts()
		wantError(t, err, errcode.REQ006)
		wantError(t, scale(), errcode.REQ006)
	})
}

func routeSetFixtureInput(app, group work.ID, name, host string) routeChangeInput {
	input := routeChangeInput{Name: name}
	input.Spec.ApplicationRef, input.Spec.Host, input.Spec.Service, input.Spec.Port = app, host, "web", "http"
	input.Spec.Exposure.Mode, input.Spec.DNS.Mode = "edge", "manual"
	input.Spec.Routing.Mode, input.Spec.Routing.GroupRefs = "single", []work.ID{group}
	return input
}

type fixtureStatement struct {
	query string
	args  []any
}

func seedReplicatedRouteSet(t *testing.T, ctx context.Context, tx pgx.Tx, statements []fixtureStatement) {
	t.Helper()
	for _, statement := range statements {
		migratedAdapterExec(t, ctx, tx, statement.query, statement.args...)
	}
}
