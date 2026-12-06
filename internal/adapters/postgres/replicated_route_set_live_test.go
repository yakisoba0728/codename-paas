//go:build integration

package postgres

import (
	"testing"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// A Docker placement with more than one replica takes one edge route. A tunnel
// route or a second route is refused at plan time with E-REQ-006, before an
// approval that the rollout could not run. A single replica keeps several
// routes.
func TestReplicatedPlacementRefusesTunnelAndMultiRouteBeforeApproval(t *testing.T) {
	ctx, dsn := testkit.Postgres(t)
	conn, err := pgx.Connect(ctx, dsn)
	requireOK(t, err)
	t.Cleanup(func() { requireOK(t, conn.Close(t.Context())) })
	_, err = conn.Exec(ctx, `
CREATE TEMP TABLE placements (org_id uuid, id uuid, application_id uuid, service_id uuid, group_id uuid, desired_replicas int,
    archived_at timestamptz);
CREATE TEMP TABLE placement_groups (org_id uuid, id uuid, runtime text, edge_server_id uuid);
CREATE TEMP TABLE routes (org_id uuid, id uuid, application_id uuid, service_id uuid, selected_group_id uuid, tunnel_id uuid,
    exposure_mode text, port_name text, routing_mode text, pending_operation_id uuid);
CREATE TEMP TABLE servers (org_id uuid, id uuid, roles text[], decommissioned_at timestamptz);
CREATE TEMP TABLE targets (org_id uuid, id uuid, server_id uuid, runtime text);
CREATE TEMP TABLE placement_group_targets (org_id uuid, group_id uuid, target_id uuid);
CREATE TEMP TABLE tunnels (org_id uuid, id uuid, group_id uuid, runtime text, phase text, remote_id text,
    observed_generation bigint, generation bigint, delete_operation_id uuid);`)
	requireOK(t, err)
	org := postgresID(scopeA.Ref().OrganizationID)
	id := func(last byte) pgtype.UUID { return postgresID(materialTestID(last)) }
	app, service, group, edge, edgeTarget := id(1), id(2), id(3), id(4), id(5)
	replicated, single := id(10), id(11)
	singleService, singleGroup := id(12), id(13)
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{"INSERT INTO placement_groups VALUES ($1,$2,'docker',$3),($1,$4,'docker',$3)", []any{org, group, edge, singleGroup}},
		{"INSERT INTO servers VALUES ($1,$2,'{edge}',NULL)", []any{org, edge}},
		{"INSERT INTO targets VALUES ($1,$2,$3,'docker')", []any{org, edgeTarget, edge}},
		{"INSERT INTO placement_group_targets VALUES ($1,$2,$4),($1,$3,$4)", []any{org, group, singleGroup, edgeTarget}},
		{"INSERT INTO placements VALUES ($1,$2,$3,$4,$5,2,NULL),($1,$6,$3,$7,$8,1,NULL)",
			[]any{org, replicated, app, service, group, single, singleService, singleGroup}},
	} {
		_, err := conn.Exec(ctx, statement.sql, statement.args...)
		requireOK(t, err)
	}
	route := func(route pgtype.UUID, service, group pgtype.UUID, mode string) {
		t.Helper()
		var tunnel any
		if mode == "tunnel" {
			tunnel = id(99)
		}
		_, err := conn.Exec(ctx, "INSERT INTO routes VALUES ($1,$2,$3,$4,$5,$6,$7,'http','single',NULL)",
			org, route, app, service, group, tunnel, mode)
		requireOK(t, err)
	}
	inTx := func(check func(db *tenantTx) error) error {
		t.Helper()
		var result error
		requireOK(t, pgx.BeginFunc(ctx, conn, func(raw pgx.Tx) error {
			result = check(&tenantTx{raw: raw, session: session{scope: scopeA}})
			return nil
		}))
		return result
	}
	shifts := func(placement pgtype.UUID) error {
		return inTx(func(db *tenantTx) error {
			_, err := db.dockerRouteShifts(ctx, app, []pgtype.UUID{placement}, false)
			return err
		})
	}
	scale := func(placement pgtype.UUID) error {
		return inTx(func(db *tenantTx) error { return db.requireReplicableRoutes(ctx, placement.Bytes) })
	}
	plan := func(planned work.ID, service, group pgtype.UUID, mode string) error {
		var input routeChangeInput
		input.Spec.Routing.Mode, input.Spec.Routing.GroupRefs = "single", []work.ID{group.Bytes}
		input.Spec.Exposure.Mode = mode
		return inTx(func(db *tenantTx) error { return db.requireReplicatedRouteSet(ctx, planned, service, input) })
	}

	// One edge route on the replicated placement is the supported shape.
	first := id(20)
	route(first, service, group, "edge")
	requireOK(t, shifts(replicated))
	requireOK(t, scale(replicated))
	requireOK(t, plan(first.Bytes, service, group, "edge"))
	wantError(t, plan(first.Bytes, service, group, "tunnel"), errcode.REQ006)
	wantError(t, plan(id(21).Bytes, service, group, "edge"), errcode.REQ006)

	// A second route reaching the replicated placement is refused by the
	// deployment plan and by a scale plan.
	route(id(21), service, group, "edge")
	wantError(t, shifts(replicated), errcode.REQ006)
	wantError(t, scale(replicated), errcode.REQ006)

	// A single-replica placement keeps several routes and a tunnel route, and
	// scaling it above one replica is refused.
	route(id(30), singleService, singleGroup, "edge")
	requireOK(t, plan(id(31).Bytes, singleService, singleGroup, "tunnel"))
	route(id(31), singleService, singleGroup, "edge")
	requireOK(t, shifts(single))
	wantError(t, scale(single), errcode.REQ006)

	tunnelOnly, tunnelGroup := id(40), id(41)
	_, err = conn.Exec(ctx, "INSERT INTO placement_groups VALUES ($1,$2,'docker',$3)", org, tunnelGroup, edge)
	requireOK(t, err)
	_, err = conn.Exec(ctx, "INSERT INTO placements VALUES ($1,$2,$3,$4,$5,2,NULL)", org, tunnelOnly, app, id(42), tunnelGroup)
	requireOK(t, err)
	route(id(43), id(42), tunnelGroup, "tunnel")
	wantError(t, shifts(tunnelOnly), errcode.REQ006)
	wantError(t, scale(tunnelOnly), errcode.REQ006)
}
