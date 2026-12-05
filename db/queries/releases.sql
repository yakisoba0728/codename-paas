-- name: ReleaseApplicationExists :one
SELECT EXISTS (
    SELECT FROM applications
    WHERE org_id = $1 AND project_id = $2 AND environment_id = $3 AND id = $4
);

-- name: ReadRevisions :many
-- Keep the cursor's timestamp and its same-timestamp IDs independently indexable under RLS.
WITH history AS NOT MATERIALIZED (
    SELECT r.id, ('sha256:' || encode(r.spec_digest, 'hex'))::text AS spec_digest, r.source_sha, r.created_at,
        ARRAY(SELECT ra.artifact_id FROM revision_artifacts ra
              WHERE ra.org_id = r.org_id AND ra.revision_id = r.id ORDER BY ra.artifact_id)::uuid[] AS artifacts,
        ARRAY(SELECT DISTINCT rs.version_id FROM revision_secrets rs
              WHERE rs.org_id = r.org_id AND rs.revision_id = r.id ORDER BY rs.version_id)::uuid[] AS secrets
    FROM revisions r
    WHERE r.org_id = $1 AND r.project_id = $2 AND r.environment_id = $3 AND r.application_id = $4
        AND (sqlc.narg(row_id)::uuid IS NULL OR r.id = sqlc.narg(row_id))
)
(
    SELECT * FROM history
    WHERE created_at = sqlc.narg(before_time)::timestamptz AND id < sqlc.narg(before_id)::uuid
        AND sqlc.narg(before_time)::timestamptz <= sqlc.arg(as_of)::timestamptz
    ORDER BY created_at DESC, id DESC LIMIT sqlc.arg(page_limit)
)
UNION ALL
(
    SELECT * FROM history
    WHERE created_at <= least(sqlc.arg(as_of)::timestamptz,
        sqlc.narg(before_time)::timestamptz - interval '1 microsecond')
    ORDER BY created_at DESC, id DESC LIMIT sqlc.arg(page_limit)
)
ORDER BY created_at DESC, id DESC LIMIT sqlc.arg(page_limit);

-- name: ReadReleases :many
WITH history AS NOT MATERIALIZED (
    SELECT r.id, r.revision_id, r.generation::bigint AS generation,
        r.observed_generation::bigint AS observed_generation, r.phase, r.created_at
    FROM releases r
    WHERE r.org_id = $1 AND r.project_id = $2 AND r.environment_id = $3 AND r.application_id = $4
        AND (sqlc.narg(row_id)::uuid IS NULL OR r.id = sqlc.narg(row_id))
)
(
    SELECT * FROM history
    WHERE created_at = sqlc.narg(before_time)::timestamptz AND id < sqlc.narg(before_id)::uuid
        AND sqlc.narg(before_time)::timestamptz <= sqlc.arg(as_of)::timestamptz
    ORDER BY created_at DESC, id DESC LIMIT sqlc.arg(page_limit)
)
UNION ALL
(
    SELECT * FROM history
    WHERE created_at <= least(sqlc.arg(as_of)::timestamptz,
        sqlc.narg(before_time)::timestamptz - interval '1 microsecond')
    ORDER BY created_at DESC, id DESC LIMIT sqlc.arg(page_limit)
)
ORDER BY created_at DESC, id DESC LIMIT sqlc.arg(page_limit);

-- name: ReadReleasePlacements :many
SELECT p.placement_id, s.active_revision_id, s.last_healthy_revision_id
FROM release_placements p
LEFT JOIN release_placement_states s ON s.org_id = p.org_id AND s.placement_id = p.placement_id
WHERE p.org_id = $1 AND p.release_id = $2
ORDER BY p.placement_id;

-- name: ReadReleaseTargets :many
SELECT target_id, serving_revision_id, phase, observed_at
FROM release_target_states
WHERE org_id = $1 AND release_id = $2
ORDER BY placement_id, target_id;

-- name: LockReleaseApplication :exec
SELECT pg_advisory_xact_lock(hashtextextended('codename/rollout/' || sqlc.arg(binding)::text, 0));

-- name: ReadRolloutCheckpoint :one
SELECT payload FROM domain_events
WHERE org_id = $1 AND project_id = $2 AND environment_id = $3
    AND event_type = 'example.codename.release.checkpoint' AND source = $4
ORDER BY occurred_at DESC, id DESC LIMIT 1;

-- name: AppendRolloutCheckpoint :exec
INSERT INTO domain_events (org_id, project_id, environment_id, id, event_type, source, occurred_at, payload)
VALUES ($1, $2, $3, gen_random_uuid(), 'example.codename.release.checkpoint', $4, clock_timestamp(), $5);

-- name: VerifyRolloutRelease :one
-- The operation names at most one release, so read that release by key instead of scanning the application history.
SELECT r.generation::bigint AS release_generation
FROM releases r
WHERE r.org_id = $1 AND r.project_id = $2 AND r.environment_id = $3 AND r.application_id = $4
    AND r.id = (SELECT o.release_id FROM operations o WHERE o.org_id = $1 AND o.id = $5);

-- name: RecordReleaseProgress :execrows
UPDATE releases SET active_revision_id = sqlc.narg(active_revision_id),
    previous_healthy_revision_id = sqlc.narg(previous_healthy_revision_id),
    observed_generation = sqlc.arg(observed_generation)::bigint, phase = sqlc.arg(phase)::text
WHERE org_id = $1 AND id = $2 AND observed_generation <= sqlc.arg(observed_generation)::bigint;

-- name: SaveReleasePlacement :exec
INSERT INTO release_placement_states (
    org_id, project_id, environment_id, application_id, placement_id, active_revision_id, last_healthy_revision_id
) VALUES ($1, $2, $3, $4, $5, sqlc.narg(active_revision_id), sqlc.narg(last_healthy_revision_id))
ON CONFLICT (org_id, placement_id) DO UPDATE
SET active_revision_id = excluded.active_revision_id, last_healthy_revision_id = excluded.last_healthy_revision_id;

-- name: SaveReleaseTarget :exec
INSERT INTO release_target_states (
    org_id, project_id, environment_id, application_id, release_id, placement_id, target_id,
    serving_revision_id, phase, observed_generation, observed_at, applied_restart_ordinal
) VALUES ($1, $2, $3, $4, $5, $6, $7, sqlc.narg(serving_revision_id),
    sqlc.arg(phase)::text, sqlc.arg(observed_generation)::bigint, $8, sqlc.arg(applied_restart_ordinal)::bigint)
ON CONFLICT (org_id, release_id, placement_id, target_id) DO UPDATE
SET serving_revision_id = excluded.serving_revision_id, phase = excluded.phase,
    observed_generation = excluded.observed_generation, observed_at = excluded.observed_at,
    applied_restart_ordinal = excluded.applied_restart_ordinal
WHERE release_target_states.observed_generation <= excluded.observed_generation
    AND release_target_states.observed_at <= excluded.observed_at
    AND release_target_states.applied_restart_ordinal <= excluded.applied_restart_ordinal;

-- name: ReleaseOperationOrganization :one
SELECT org_id FROM operation_index WHERE id = $1;

-- name: ReadReleaseOperation :one
SELECT o.project_id, o.environment_id, o.plan_id, o.subject_id, o.subject_kind, o.action,
    o.release_id, o.phase::text, o.reason, o.created_at, o.finished_at, o.failure_class
FROM operations o JOIN organizations tenant ON tenant.id = o.org_id
WHERE o.org_id = $1 AND o.id = $2 AND tenant.installation_id = $3
    AND (o.release_id IS NOT NULL OR o.action IN ('planResolveHeldOperation', 'planAdoptOperationTransition', 'planAppRestart', 'planAppDeploy', 'planProjectCreate',
        'planEnvironmentCreate', 'planEnvironmentAIPolicy', 'planAppDelete', 'planAppScale', 'planOperationCancel',
        'planServerAdd', 'planServerEdit', 'planServerRemove', 'planClusterConnect', 'planPlacementGroupSet',
        'planAgentRevoke', 'planClusterRemove', 'planProviderAccountRevoke', 'planUserAccountDelete',
        'planBackupDestination', 'planBackupPolicySet', 'planBackupCreate', 'planBackupVerify',
        'planBuildPoolSet', 'planRegistrySet', 'planSourceConnect', 'planArtifactSubmit', 'planSecretSet', 'planSecretBind', 'planSecretRevoke')
        OR (o.actor_id = sqlc.arg(actor_id) AND o.action IN ('planNotificationSet', 'planProviderAccountConnect',
            'planSpecApply', 'planImportBundle', 'planNotificationTest', 'planRouteSet', 'planRouteDelete',
            'planTunnelConnect', 'planTunnelRotate', 'planTunnelDelete')));

-- name: SyncRolloutOperation :execrows
UPDATE operations SET phase = sqlc.arg(phase)::text::operation_phase, reason = sqlc.narg(reason),
    finished_at = CASE WHEN sqlc.arg(terminal)::boolean THEN clock_timestamp() ELSE NULL END
WHERE org_id = $1 AND id = $2 AND release_id = $2 AND finished_at IS NULL
    AND phase <> 'Cancelling' AND (phase <> 'Held' OR reason = 'result-unknown')
    AND cancel_requested_at IS NULL;

-- name: ReadProductRolloutApplication :one
SELECT coalesce(r.application_id, op.subject_id)::uuid AS subject_id, op.project_id, op.environment_id
FROM operations op JOIN organizations org ON org.id = op.org_id
LEFT JOIN releases r ON (r.org_id,r.id)=(op.org_id,op.release_id) AND op.action='planResolveHeldOperation'
WHERE op.org_id = $1 AND op.id = $2 AND org.installation_id = $3 AND op.trust_generation = sqlc.arg(trust_generation)::bigint
  AND op.scope_kind = 'environment'
  AND ((op.action IN ('planAppDeploy', 'planReleaseRollback') AND op.release_id IS NOT NULL)
       OR (op.action = 'planAppRestart' AND op.release_id IS NULL) OR r.id IS NOT NULL);
