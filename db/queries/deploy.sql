-- name: LockDeployApplication :one
SELECT generation::bigint, spec_digest::bytea, spec, registry_id, source_id
FROM applications
WHERE org_id = $1 AND project_id = $2 AND environment_id = $3 AND id = $4 AND archived_at IS NULL
FOR UPDATE;

-- name: ResolveDeployRevision :many
SELECT r.source_sha, a.digest::bytea, a.registry_id, registry.generation::bigint AS registry_generation,
    COALESCE(source.generation::bigint, 0::bigint)::bigint AS source_generation
FROM revisions r
JOIN revision_artifacts ra ON ra.org_id = r.org_id AND ra.revision_id = r.id
JOIN artifact_submissions a ON a.org_id = ra.org_id AND a.id = ra.artifact_id
JOIN registry_accounts registry ON registry.org_id = a.org_id AND registry.id = a.registry_id
JOIN applications application ON application.org_id = r.org_id AND application.id = r.application_id
LEFT JOIN source_connections source ON source.org_id = application.org_id AND source.id = application.source_id
WHERE r.org_id = $1 AND r.application_id = $2 AND r.id = $3
    AND (sqlc.arg(observed_only)::boolean OR NOT EXISTS (
        SELECT FROM revision_secrets rs JOIN secret_versions sv ON sv.org_id = rs.org_id AND sv.id = rs.version_id
        WHERE rs.org_id = r.org_id AND rs.revision_id = r.id AND sv.revoked_at IS NOT NULL
    ))
ORDER BY a.id LIMIT 2;

-- name: DeploymentRevisionMatchesRegistry :one
SELECT EXISTS (
    SELECT FROM revisions r
    JOIN revision_artifacts ra ON (ra.org_id, ra.revision_id) = (r.org_id, r.id)
    JOIN artifact_submissions a ON (a.org_id, a.id) = (ra.org_id, ra.artifact_id)
    WHERE r.org_id = $1 AND r.application_id = $2 AND r.id = $3 AND a.registry_id = $4
);

-- name: ReadDeploySecrets :many
SELECT DISTINCT sv.secret_id, sv.version_no::bigint AS version_no
FROM revision_secrets rs JOIN secret_versions sv ON sv.org_id = rs.org_id AND sv.id = rs.version_id
WHERE rs.org_id = $1 AND rs.revision_id = $2 ORDER BY sv.secret_id;

-- name: ReadDeployPlacements :many
SELECT p.id, p.generation::bigint, p.service_id, p.group_id, p.desired_replicas, p.server_pin, g.runtime::text,
    g.generation::bigint AS group_generation, s.availability, ps.active_revision_id, ps.last_healthy_revision_id
FROM placements p
JOIN placement_groups g ON g.org_id = p.org_id AND g.id = p.group_id
JOIN services s ON s.org_id = p.org_id AND s.id = p.service_id
LEFT JOIN release_placement_states ps ON ps.org_id = p.org_id AND ps.placement_id = p.id
WHERE p.org_id = $1 AND p.application_id = $2 AND p.archived_at IS NULL AND s.archived_at IS NULL
    AND (cardinality(sqlc.arg(ids)::uuid[]) = 0 OR p.id = ANY(sqlc.arg(ids)))
ORDER BY p.id LIMIT 101;

-- name: ReadKubernetesPlanPlacements :many
SELECT id, name::text AS name
FROM placements
WHERE org_id = $1 AND application_id = $2 AND id = ANY(sqlc.arg(ids)::uuid[]);

-- name: ReadDeployRevisionSpec :one
SELECT immutable_spec FROM revisions WHERE org_id = $1 AND application_id = $2 AND id = $3;

-- name: ReadDeployTargetVersions :many
SELECT m.group_id, t.id, t.generation::bigint, t.capabilities, a.id AS agent_id,
    a.enrollment_generation::bigint, a.trust_generation::bigint
FROM placement_group_targets m
JOIN targets t ON t.org_id = m.org_id AND t.id = m.target_id
JOIN agents a ON a.org_id = t.org_id AND a.target_id = t.id AND a.revoked_at IS NULL AND a.approved_at IS NOT NULL
WHERE m.org_id = $1 AND m.group_id = ANY(sqlc.arg(groups)::uuid[])
ORDER BY m.group_id, t.id, a.id LIMIT 501;

-- name: ReadDeployRoutes :many
SELECT id, route_generation::bigint, exposure_mode
FROM routes WHERE org_id = $1 AND application_id = $2 ORDER BY id;

-- name: ReadReleaseForOperation :one
SELECT id, project_id, environment_id, subject_id
FROM operations WHERE org_id = $1 AND plan_id = $2 AND phase IN ('Queued','Resolve','Build','Publish') AND release_id IS NULL;

-- name: InsertAcceptedRelease :exec
INSERT INTO releases (org_id, project_id, environment_id, application_id, id, revision_id, generation, phase)
VALUES ($1, $2, $3, $4, $5, $6, sqlc.arg(generation)::bigint, 'Pending');

-- name: InsertAcceptedReleasePlacements :execrows
INSERT INTO release_placements (org_id, project_id, environment_id, application_id, release_id, placement_id)
SELECT p.org_id, p.project_id, p.environment_id, p.application_id, sqlc.arg(release_id)::uuid, p.id
FROM placements p WHERE p.org_id = $1 AND p.application_id = $2 AND p.id = ANY(sqlc.arg(ids)::uuid[]);

-- name: AdvanceAcceptedDeployment :execrows
UPDATE applications SET generation = generation + 1, resource_version = resource_version + 1, updated_at = now()
WHERE org_id = $1 AND id = $2 AND generation = sqlc.arg(previous_generation)::bigint;

-- name: AttachAcceptedRelease :execrows
UPDATE operations SET release_id = sqlc.arg(release_id) WHERE org_id = $1 AND id = $2 AND release_id IS NULL;

-- name: ReleasePolicyGeneration :one
SELECT e.policy_generation::bigint FROM environments e
JOIN organizations o ON o.id = e.org_id
WHERE o.installation_id = $1 AND e.org_id = $2 AND e.project_id = $3 AND e.id = $4;

-- name: ResolveRollbackRevision :one
SELECT s.active_revision_id, s.last_healthy_revision_id,
    (SELECT r.revision_id
     FROM releases r JOIN release_placements rp ON rp.org_id = r.org_id AND rp.release_id = r.id
     WHERE r.org_id = s.org_id AND r.application_id = s.application_id AND rp.placement_id = s.placement_id
         AND r.phase = 'Ready' AND r.revision_id <> COALESCE(s.active_revision_id, s.last_healthy_revision_id)
     ORDER BY r.created_at DESC, r.id DESC LIMIT 1)::uuid AS previous_revision
FROM release_placement_states s
WHERE s.org_id = $1 AND s.application_id = $2 AND s.placement_id = $3;

-- name: ReadReleasePlanSubject :one
SELECT name::text AS name, generation::bigint AS generation
FROM applications
WHERE org_id = $1 AND project_id = $2 AND environment_id = $3 AND id = $4 AND archived_at IS NULL;

-- name: ResolveRegisteredImageRevision :one
SELECT r.id
FROM applications app
JOIN revisions r ON (r.org_id, r.application_id) = (app.org_id, app.id)
JOIN revision_artifacts ra ON (ra.org_id, ra.revision_id) = (r.org_id, r.id)
JOIN artifact_submissions artifact ON (artifact.org_id, artifact.id) = (ra.org_id, ra.artifact_id)
WHERE app.org_id = $1 AND app.project_id = $2 AND app.environment_id = $3 AND app.id = $4
    AND app.archived_at IS NULL AND r.spec_digest = app.spec_digest
    AND artifact.registry_id = app.registry_id
    AND (sqlc.narg(registry_id)::uuid IS NULL OR artifact.registry_id = sqlc.narg(registry_id))
    AND artifact.digest = sqlc.arg(image_digest)::bytea
ORDER BY r.created_at DESC, r.id DESC LIMIT 1;

-- name: ResolveObservedGitRevision :one
SELECT r.id
FROM applications app
JOIN source_connections src ON (src.org_id, src.id) = (app.org_id, app.source_id)
JOIN trigger_observation_heads head ON (head.org_id, head.source_id) = (src.org_id, src.id)
JOIN revisions r ON (r.org_id, r.application_id) = (app.org_id, app.id)
JOIN revision_artifacts ra ON (ra.org_id, ra.revision_id) = (r.org_id, r.id)
JOIN artifact_submissions artifact ON (artifact.org_id, artifact.id) = (ra.org_id, ra.artifact_id)
WHERE app.org_id = $1 AND app.project_id = $2 AND app.environment_id = $3 AND app.id = $4
    AND app.archived_at IS NULL AND r.spec_digest = app.spec_digest
    AND head.source_ref = CASE WHEN left(src.approved_branch, 11) = 'refs/heads/' THEN src.approved_branch
        ELSE 'refs/heads/' || src.approved_branch END
    AND head.head_sha = sqlc.arg(commit_sha)::text AND r.source_sha = head.head_sha
    AND artifact.registry_id = app.registry_id
    AND ((r.verified_build_ref IS NULL AND artifact.source_sha = head.head_sha) OR EXISTS (
        SELECT FROM verified_builder_evidence evidence
        WHERE (evidence.org_id, evidence.id) = (r.org_id, r.verified_build_ref)
          AND (evidence.source_id, evidence.approved_ref, evidence.verified_commit, evidence.image_digest)
            = (src.id, head.source_ref, head.head_sha, artifact.digest)
    ))
ORDER BY r.created_at DESC, r.id DESC LIMIT 1;
