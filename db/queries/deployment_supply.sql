-- name: ReadDeploymentSource :one
SELECT app.spec, app.spec_digest::bytea, app.registry_id, registry.generation::bigint AS registry_generation,
    registry.origin, registry.repository, registry.pull_version_id, registry.push_version_id,
    app.source_id, coalesce(src.generation, 0)::bigint AS source_generation, src.github_installation_id, src.repository_id,
    src.private_key_version_id, src.approved_branch,
    EXISTS (SELECT FROM secret_versions v JOIN secret_refs ref ON (ref.org_id, ref.id) = (v.org_id, v.secret_id)
        WHERE (v.org_id, v.id) = (src.org_id, src.private_key_version_id) AND v.purpose = 'source-key'
            AND v.revoked_at IS NULL AND ref.archived_at IS NULL AND NOT ref.needs_review) AS source_usable
FROM applications app
JOIN registry_accounts registry ON (registry.org_id, registry.id) = (app.org_id, app.registry_id)
LEFT JOIN source_connections src ON (src.org_id, src.id) = (app.org_id, app.source_id)
WHERE app.org_id = $1 AND app.project_id = $2 AND app.environment_id = $3 AND app.id = $4 AND app.archived_at IS NULL
  AND (sqlc.narg(registry_id)::uuid IS NULL OR registry.id = sqlc.narg(registry_id))
  AND (registry.pull_version_id IS NULL OR EXISTS (
      SELECT FROM secret_versions s WHERE (s.org_id, s.id) = (registry.org_id, registry.pull_version_id)
          AND s.purpose = 'registry-pull' AND s.revoked_at IS NULL))
  AND (registry.push_version_id IS NULL OR EXISTS (
      SELECT FROM secret_versions s WHERE (s.org_id, s.id) = (registry.org_id, registry.push_version_id)
          AND s.purpose = 'registry-push' AND s.revoked_at IS NULL));

-- name: ReadDeploymentBuildPools :many
SELECT b.id, b.generation::bigint AS generation, b.architecture, b.max_concurrent
FROM build_pools b
WHERE b.org_id = $1 AND (sqlc.narg(pool_id)::uuid IS NULL OR b.id = sqlc.narg(pool_id))
  AND EXISTS (
    SELECT FROM build_pool_members m JOIN servers s ON (s.org_id, s.id) = (m.org_id, m.server_id)
    WHERE (m.org_id, m.pool_id) = (b.org_id, b.id) AND s.roles = ARRAY['builder']::agent_role[]
      AND NOT s.isolation_degraded AND s.decommissioned_at IS NULL
  )
ORDER BY b.id LIMIT 2;

-- name: ReadDeploymentBuilders :many
SELECT s.id, s.generation::bigint AS generation
FROM build_pool_members m JOIN servers s ON (s.org_id, s.id) = (m.org_id, m.server_id)
WHERE m.org_id = $1 AND m.pool_id = $2 AND s.roles = ARRAY['builder']::agent_role[]
  AND NOT s.isolation_degraded AND s.decommissioned_at IS NULL
ORDER BY s.id LIMIT 101;

-- name: DeploymentCommitObserved :one
SELECT EXISTS (
    SELECT FROM trigger_observation_heads h
    WHERE h.org_id = $1 AND h.source_id = $2 AND h.source_ref = $3 AND h.head_sha = sqlc.arg(head_sha)::text
);

-- name: ReadSupplyOperation :one
SELECT op.project_id, op.environment_id, op.subject_id, op.plan_id, op.trust_generation::bigint, op.phase,
    op.cancel_requested_at, op.release_id, op.trigger_ref, plan.sanitized_diff, plan.base_generation::bigint,
    plan.actor_kind, installation.trust_generation::bigint AS current_trust,
    (installation.restore_locked OR installation.issuance_locked OR installation.upgrade_failed_locked)::boolean AS writes_locked,
    (plan.phase = 'Applied' AND plan.plan_digest = op.plan_digest)::boolean AS applied_review
FROM operations op
JOIN change_plans plan ON (plan.org_id, plan.id) = (op.org_id, op.plan_id)
JOIN organizations org ON org.id = op.org_id
JOIN installations installation ON installation.id = org.installation_id
WHERE op.org_id = $1 AND op.id = $2 AND installation.id = sqlc.arg(installation_id)::uuid AND op.action = 'planAppDeploy';

-- name: ReadSupplyBuildEvidence :many
SELECT evidence.id, evidence.source_id, evidence.approved_ref, evidence.verified_commit,
    evidence.image_digest::bytea, t.server_id
FROM verified_builder_evidence evidence
JOIN operation_steps step ON (step.org_id, step.operation_id, step.step_no)
    = (evidence.org_id, evidence.operation_id, evidence.step_no)
JOIN targets t ON (t.org_id, t.id) = (step.org_id, step.target_id)
WHERE evidence.org_id = $1 AND evidence.operation_id = $2
ORDER BY evidence.id LIMIT 2;

-- name: FindSupplyRevision :one
SELECT r.id
FROM revisions r
JOIN revision_artifacts link ON (link.org_id, link.revision_id) = (r.org_id, r.id)
WHERE r.org_id = $1 AND r.application_id = $2 AND r.spec_digest = sqlc.arg(spec_digest)::bytea
  AND link.artifact_id = sqlc.arg(artifact_id)
  AND r.source_sha IS NOT DISTINCT FROM sqlc.narg(source_sha)::text
  AND (sqlc.narg(build_ref)::uuid IS NULL OR EXISTS (
      SELECT FROM verified_builder_evidence prior
      JOIN verified_builder_evidence approved ON approved.org_id = prior.org_id AND approved.id = sqlc.narg(build_ref)
      WHERE prior.org_id = r.org_id AND prior.id = r.verified_build_ref
        AND (prior.source_id, prior.approved_ref, prior.verified_commit, prior.image_digest)
          = (approved.source_id, approved.approved_ref, approved.verified_commit, approved.image_digest)
  ))
  AND (SELECT coalesce(jsonb_agg(jsonb_build_array(s.service_id, s.version_id, s.purpose)
        ORDER BY s.service_id, s.version_id, s.purpose), '[]'::jsonb)
    FROM revision_secrets s WHERE (s.org_id, s.revision_id) = (r.org_id, r.id)) = sqlc.arg(secrets)::jsonb
  AND coalesce(r.immutable_spec->'runtimeSecretVersions','{}'::jsonb) = sqlc.arg(runtime_versions)::jsonb
ORDER BY r.created_at, r.id LIMIT 1;

-- name: InsertSupplyRevision :exec
INSERT INTO revisions (org_id, project_id, environment_id, application_id, id, spec_digest,
    source_sha, immutable_spec, origin_operation_id, origin_plan_id, verified_build_ref)
VALUES ($1,$2,$3,$4,$5,sqlc.arg(spec_digest)::bytea,sqlc.narg(source_sha),sqlc.arg(immutable_spec)::jsonb,sqlc.arg(origin_operation_id)::uuid,sqlc.arg(origin_plan_id)::uuid,sqlc.narg(verified_build_ref)::uuid);

-- name: LinkSupplyRevisionArtifact :exec
INSERT INTO revision_artifacts (org_id, project_id, environment_id, application_id, revision_id, artifact_id)
VALUES ($1,$2,$3,$4,$5,$6);

-- name: ReadSupplyReleaseRevision :one
SELECT revision_id FROM releases WHERE org_id = $1 AND id = $2;

-- name: TakeBuildPoolSlot :one
SELECT true::boolean AS acquired
FROM generate_series(1, sqlc.arg(capacity)::integer) slot
WHERE pg_try_advisory_xact_lock(hashtextextended(
    'codename/build-pool/' || sqlc.arg(pool)::text || '/' || slot::text, 0))
LIMIT 1;

-- name: ReadSupplyServices :many
SELECT id, spec, secret_bindings
FROM services
WHERE org_id = $1 AND project_id = $2 AND environment_id = $3 AND application_id = $4
ORDER BY id LIMIT 51;

-- name: ReadSupplySecret :one
SELECT ref.secret_key, version.id, version.version_no::bigint AS version_no
FROM secret_refs ref
JOIN LATERAL (
    SELECT v.id, v.version_no, v.revoked_at
    FROM secret_versions v WHERE (v.org_id, v.secret_id) = (ref.org_id, ref.id) AND v.purpose = sqlc.arg(purpose)::text
      AND (sqlc.narg(version_id)::uuid IS NULL OR v.id = sqlc.narg(version_id))
    ORDER BY v.version_no DESC LIMIT 1
) version ON true
WHERE ref.org_id = $1 AND ref.id = $2 AND ref.archived_at IS NULL AND NOT ref.needs_review AND version.revoked_at IS NULL
    AND (ref.project_id IS NULL OR ref.project_id = sqlc.arg(project_id)::uuid)
    AND (ref.environment_id IS NULL OR ref.environment_id = sqlc.arg(environment_id)::uuid);

-- name: InsertSupplyRevisionSecret :exec
INSERT INTO revision_secrets (org_id, project_id, environment_id, application_id, revision_id, service_id, version_id, purpose)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8);
