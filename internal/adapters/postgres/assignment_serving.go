package postgres

import (
	"context"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// assignmentServingSQL joins each active routed Docker slot of the listed
// placements with two signed reports: the slot node's serving uplink for the
// placement's current revision and the group edge's latest view of every route
// of the service. A slot is ready only while every such edge view lists its
// uplink among the ready backends. Without an edge report of every route, or
// while a rollout leaves the placement without one active revision, there is
// no row, so the API never claims serving or exclusion it has not observed.
// An edge view older than edgeViewValidity no longer counts either.
const assignmentServingSQL = `
WITH listed AS (
    SELECT DISTINCT p.org_id,p.id,p.service_id,p.group_id,p.desired_replicas,g.edge_server_id
    FROM assignments chosen
    JOIN placements p ON (p.org_id,p.id)=(chosen.org_id,chosen.placement_id)
    JOIN placement_groups g ON (g.org_id,g.id)=(p.org_id,p.group_id)
    WHERE chosen.org_id=$1 AND chosen.id=ANY($2::uuid[]) AND g.runtime='docker' AND g.edge_server_id IS NOT NULL
), slots AS (
    SELECT l.*,a.id AS assignment,a.slot,a.target_id,(
        SELECT instance->>'private_uplink'
        FROM resource_observations w
        CROSS JOIN LATERAL jsonb_array_elements(
            CASE WHEN jsonb_typeof(w.observation->'docker_serving_revisions')='array'
                 THEN w.observation->'docker_serving_revisions' END) instance
        WHERE (w.org_id,w.target_id)=(a.org_id,a.target_id) AND w.observation->>'resource_id'=l.service_id::text
          AND (instance->>'placement_id',instance->>'slot',instance->>'revision_id')
            =(l.id::text,a.slot::text,current.active_revision_id::text)
        ORDER BY w.observed_at DESC LIMIT 1
    ) AS uplink
    FROM listed l
    JOIN assignments a ON (a.org_id,a.placement_id,a.active_group_id)=(l.org_id,l.id,l.group_id)
    JOIN release_placement_states current ON (current.org_id,current.placement_id)=(l.org_id,l.id)
        AND current.active_revision_id IS NOT NULL
), seen AS (
    SELECT s.assignment,s.id AS placement,s.desired_replicas,min(edge.observed_at) AS observed_at,
           bool_and(s.uplink IS NOT NULL AND CASE WHEN jsonb_typeof(edge.observation->'ready_edge_backends')='array'
                         THEN edge.observation->'ready_edge_backends' ? s.uplink ELSE false END) AS ready
    FROM slots s
    JOIN routes r ON (r.org_id,r.service_id,r.selected_group_id)=(s.org_id,s.service_id,s.group_id)
    JOIN targets edge_target ON (edge_target.org_id,edge_target.server_id)=(s.org_id,s.edge_server_id)
        AND edge_target.runtime='docker'
    LEFT JOIN LATERAL (
        SELECT o.observed_at,o.observation FROM resource_observations o
        WHERE (o.org_id,o.target_id)=(edge_target.org_id,edge_target.id) AND o.observation->>'resource_id'=r.id::text
        ORDER BY o.observed_at DESC LIMIT 1
    ) edge ON true
    GROUP BY s.assignment,s.id,s.desired_replicas
    HAVING bool_and(edge.observed_at IS NOT NULL)
       AND bool_and(edge.observed_at >= statement_timestamp() - make_interval(secs => $3))
)
SELECT assignment,ready,count(*) FILTER (WHERE ready) OVER (PARTITION BY placement)::integer,
       desired_replicas::integer,observed_at
FROM seen`

// edgeViewValidity bounds how old an edge's view of a route may be and still
// back a serving claim. It is the longest validity of a SessionLease (02 §5.2):
// an edge whose session could have lapsed since its report no longer vouches
// for what it routes (failed-candidate follow-up ruling R-2).
const edgeViewValidity = 30 * time.Second

// assignmentServing reads the edge's signed view of the listed routed Docker slots.
func (db *tenantTx) assignmentServing(ctx context.Context, ids []pgtype.UUID) (map[work.ID]ports.FleetAssignmentServing, error) {
	result := make(map[work.ID]ports.FleetAssignmentServing)
	if len(ids) == 0 {
		return result, nil
	}
	rows, err := db.raw.Query(ctx, assignmentServingSQL, db.org(), ids, edgeViewValidity.Seconds())
	if err != nil {
		return nil, databaseError("could not read the edge view of assignments", err)
	}
	type served struct {
		id    pgtype.UUID
		state ports.FleetAssignmentServing
	}
	items, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (served, error) {
		var item served
		var ready, desired int32
		var observed time.Time
		err := row.Scan(&item.id, &item.state.Ready, &ready, &desired, &observed)
		item.state.ReadyReplicas, item.state.Desired, item.state.ObservedAt = int(ready), int(desired), observed.UTC()
		return item, err
	})
	if err != nil {
		return nil, databaseError("could not read the edge view of assignments", err)
	}
	for _, item := range items {
		result[item.id.Bytes] = item.state
	}
	return result, nil
}
