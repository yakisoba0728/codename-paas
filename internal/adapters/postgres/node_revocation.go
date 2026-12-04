package postgres

import (
	"context"
	"strings"
	"unicode/utf8"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

func (tx *tenantTx) reviewAgentRevoke(ctx context.Context, agent pgtype.UUID, body fleetPlanInput, review *fleetReview) error {
	if body.Compromised == nil || strings.TrimSpace(body.Reason) == "" || utf8.RuneCountInString(body.Reason) > 512 {
		return errcode.REQ006
	}
	scope := tx.session.scope.Ref()
	if err := lockAgentIdentity(ctx, tx.raw, scope.InstallationID, scope.OrganizationID, agent.Bytes); err != nil {
		return err
	}
	var revoked pgtype.Timestamptz
	var target pgtype.UUID
	var sealID []byte
	err := tx.raw.QueryRow(ctx, `
SELECT a.enrollment_generation::bigint, a.revoked_at, a.target_id, k.key_id::bytea
FROM agents a LEFT JOIN agent_sealing_keys k
  ON (k.org_id,k.agent_id,k.enrollment_generation)=(a.org_id,a.id,a.enrollment_generation)
 AND k.retired_at IS NULL AND k.revoked_at IS NULL
WHERE a.org_id=$1 AND a.id=$2`, tx.org(), agent).Scan(&review.current, &revoked, &target, &sealID)
	if err != nil {
		return requiredLookupError(err)
	}
	if revoked.Valid {
		return errcode.RES002
	}
	if err := review.check(); err != nil {
		return err
	}
	review.name, review.impact = work.ID(agent.Bytes).String(), "disruptive"
	review.differences = []ports.PlanDifferenceRecord{{Component: "agent", Change: "replace",
		Reference: agent.Bytes, After: "Revoked"}}
	review.basis = []any{target.Bytes, review.current, *body.Compromised}
	if len(sealID) != 0 {
		review.differences = append(review.differences, ports.PlanDifferenceRecord{Component: "sealing-key",
			Change: "replace", Before: "sha256:" + work.Digest(sealID).String(), After: "Revoked"})
	}
	rows, err := tx.raw.Query(ctx, nodeRevocationDiff, tx.org(), agent, target, sealID, *body.Compromised)
	if err != nil {
		return databaseError("could not review node revocation", err)
	}
	details, err := pgx.CollectRows(rows, scanFleetDifference)
	if err != nil {
		return databaseError("could not read node revocation review", err)
	}
	review.differences = append(review.differences, details...)
	review.apply = func(ctx context.Context, plan model.ChangePlan) error {
		return tx.revokeAgent(ctx, agent, *body.Compromised, plan)
	}
	return nil
}

func scanFleetDifference(row pgx.CollectableRow) (ports.PlanDifferenceRecord, error) {
	var component, detail string
	var ref pgtype.UUID
	err := row.Scan(&component, &ref, &detail)
	return ports.PlanDifferenceRecord{Component: component, Reference: ref.Bytes, Change: "replace", Before: detail}, err
}

const nodeRevocationDiff = `
WITH target AS (
    SELECT org_id,id,server_id,cluster_id FROM targets WHERE org_id=$1 AND id=$3
), groups AS (
    SELECT m.group_id FROM placement_group_targets m JOIN target t ON (m.org_id,m.target_id)=(t.org_id,t.id)
    UNION
    SELECT g.id FROM placement_groups g JOIN target t ON (g.org_id,g.edge_server_id)=(t.org_id,t.server_id)
)
SELECT 'certificate' AS component, NULL::uuid AS ref, encode(c.serial,'hex') AS detail
FROM agent_certificates c WHERE $5 AND c.org_id=$1 AND c.agent_id=$2 AND c.revoked_at IS NULL
UNION ALL
SELECT 'assignment', a.id, '' FROM assignments a WHERE a.org_id=$1 AND a.target_id=$3 AND a.retired_at IS NULL
UNION ALL
SELECT 'placement', state.placement_id, '' FROM release_target_states state
WHERE state.org_id=$1 AND state.target_id=$3 AND state.serving_revision_id IS NOT NULL
GROUP BY state.placement_id
UNION ALL
SELECT 'route', route_id, '' FROM route_groups WHERE org_id=$1 AND group_id IN (SELECT group_id FROM groups)
GROUP BY route_id
UNION ALL
SELECT 'tunnel-connector', id, '' FROM tunnels WHERE org_id=$1 AND group_id IN (SELECT group_id FROM groups) AND phase <> 'Deleted'
UNION ALL
SELECT 'cluster-binding', b.environment_id, b.namespace::text FROM cluster_bindings b JOIN target t
  ON (b.org_id,b.cluster_id)=(t.org_id,t.cluster_id)
UNION ALL
SELECT 'secret-version', s.delivery_secret_id, s.delivery_secret_version_id::text
FROM step_signing_intents s JOIN signed_envelopes e USING (org_id,operation_id,step_no,sequence_no)
WHERE s.org_id=$1 AND s.agent_id=$2 AND s.delivery_key_id=$4
GROUP BY s.delivery_secret_id,s.delivery_secret_version_id
ORDER BY component,ref,detail`

func (tx *tenantTx) revokeAgent(ctx context.Context, agent pgtype.UUID, compromised bool, plan model.ChangePlan) error {
	tag, err := tx.raw.Exec(ctx, `
WITH stamp AS (SELECT clock_timestamp() AS at),
revoked AS (
    UPDATE agents SET revoked_at=stamp.at FROM stamp WHERE org_id=$1 AND id=$2 AND revoked_at IS NULL
    RETURNING org_id,id,enrollment_generation,revoked_at
), sealed AS (
    UPDATE agent_sealing_keys k SET revoked_at=a.revoked_at FROM revoked a
    WHERE (k.org_id,k.agent_id,k.enrollment_generation)=(a.org_id,a.id,a.enrollment_generation)
      AND k.retired_at IS NULL AND k.revoked_at IS NULL
), certificates AS (
    UPDATE agent_certificates c SET revoked_at=a.revoked_at FROM revoked a
    WHERE $3 AND (c.org_id,c.agent_id)=(a.org_id,a.id) AND c.revoked_at IS NULL
)
INSERT INTO revocations (org_id, sequence, subject_type, subject_id, trust_generation, proof_digest, occurred_at)
SELECT a.org_id, (SELECT coalesce(max(sequence),0)+1 FROM revocations WHERE org_id=a.org_id),
       'agent', a.id, i.trust_generation, $4, a.revoked_at
FROM revoked a JOIN organizations o ON o.id=a.org_id JOIN installations i ON i.id=o.installation_id`,
		tx.org(), agent, compromised, plan.Digest[:])
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errcode.RES002
	}
	_, err = tx.raw.Exec(ctx, `
INSERT INTO audit_events (org_id,public_id,request_id,action,result,safe_fields)
VALUES ($1,gen_random_uuid(),$2,'agent.revoke','allowed',
        jsonb_build_object('agentId',$3::uuid,'compromised',$4::boolean,'planId',$5::uuid))`,
		tx.org(), postgresID(work.ID(tx.session.TraceID())), agent, compromised, postgresID(work.ID(plan.ID)))
	return err
}

func (tx *tenantTx) reviewClusterRemoval(ctx context.Context, cluster pgtype.UUID, review *fleetReview) error {
	var target pgtype.UUID
	var decommissioned pgtype.Timestamptz
	err := tx.raw.QueryRow(ctx, `
SELECT c.name::text,c.generation::bigint,c.decommissioned_at,t.id
FROM clusters c LEFT JOIN targets t ON (c.org_id,c.id)=(t.org_id,t.cluster_id)
WHERE c.org_id=$1 AND c.id=$2`, tx.org(), cluster).Scan(&review.name, &review.current, &decommissioned, &target)
	if err != nil {
		return requiredLookupError(err)
	}
	review.impact = "disruptive"
	review.differences = []ports.PlanDifferenceRecord{{Component: "cluster", Change: "replace",
		Reference: cluster.Bytes, After: "Decommissioned"}}
	rows, err := tx.raw.Query(ctx, clusterRemovalBlockers, tx.org(), target)
	if err != nil {
		return databaseError("could not review cluster decommission", err)
	}
	blockers, err := pgx.CollectRows(rows, scanFleetDifference)
	if err != nil {
		return databaseError("could not read cluster decommission review", err)
	}
	review.differences = append(review.differences, blockers...)
	if decommissioned.Valid || len(blockers) != 0 {
		review.blocked = errcode.RES002
	}
	review.apply = func(ctx context.Context, _ model.ChangePlan) error {
		tag, err := tx.raw.Exec(ctx, `
UPDATE clusters SET decommissioned_at=now(),generation=generation+1,updated_at=now()
WHERE org_id=$1 AND id=$2 AND decommissioned_at IS NULL`, tx.org(), cluster)
		if err := affected("could not decommission cluster", tag.RowsAffected(), err); err != nil {
			return err
		}
		_, err = tx.raw.Exec(ctx, `DELETE FROM cluster_namespace_reservations WHERE org_id=$1 AND cluster_id=$2`, tx.org(), cluster)
		return err
	}
	review.basis = []any{target.Bytes, decommissioned.Valid}
	return nil
}

const clusterRemovalBlockers = `
SELECT 'live-agent' AS component,id, '' AS detail FROM agents WHERE org_id=$1 AND target_id=$2 AND revoked_at IS NULL
UNION ALL
SELECT 'open-enrollment',id,'' FROM enrollments WHERE org_id=$1 AND target_id=$2 AND revoked_at IS NULL
    AND expires_at>statement_timestamp() AND phase IN ('Pending','Approved') AND agent_id IS NULL
UNION ALL
SELECT 'placement',latest.placement_id,'' FROM (
    SELECT DISTINCT ON (s.placement_id) s.placement_id,s.serving_revision_id,s.phase
    FROM release_target_states s JOIN releases rel ON (rel.org_id,rel.id)=(s.org_id,s.release_id)
    WHERE s.org_id=$1 AND s.target_id=$2
    ORDER BY s.placement_id,rel.generation DESC,s.observed_at DESC,s.release_id
) latest
WHERE latest.serving_revision_id IS NOT NULL OR latest.phase IN ('Prepare','Verify','Shift','Drain')
UNION ALL
SELECT 'route',r.route_id,'' FROM route_groups r JOIN placement_group_targets t ON (r.org_id,r.group_id)=(t.org_id,t.group_id)
WHERE r.org_id=$1 AND t.target_id=$2
ORDER BY component,id`

// Serialize revocation with signing in the organization, including reads of
// other nodes' historical certificates used to authorize the next stage.
func lockNodeRevocation(ctx context.Context, tx pgx.Tx, org work.ID, exclusive bool) error {
	key := "codename.node-revocation:" + org.String()
	statement := "SELECT pg_advisory_xact_lock_shared(hashtextextended($1,0))"
	if exclusive {
		statement = "SELECT pg_advisory_xact_lock(hashtextextended($1,0))"
	}
	_, err := tx.Exec(ctx, statement, key)
	return databaseError("could not lock node revocation", err)
}
