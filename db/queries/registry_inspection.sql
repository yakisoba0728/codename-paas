-- name: ReadRegistryInspection :one
SELECT r.origin, r.repository, s.id AS secret_id, p.key_id, p.ciphertext
FROM applications a
JOIN organizations o ON o.id = a.org_id
JOIN installations i ON i.id = o.installation_id
JOIN registry_accounts r ON (r.org_id, r.id) = (a.org_id, a.registry_id)
JOIN secret_versions v ON (v.org_id, v.id) = (r.org_id, r.pull_version_id)
JOIN secret_refs s ON (s.org_id, s.id) = (v.org_id, v.secret_id)
JOIN secret_payloads p ON (p.org_id, p.version_id, p.purpose) = (v.org_id, v.id, v.purpose)
WHERE i.id = sqlc.arg(installation_id) AND i.trust_generation = sqlc.arg(trust_generation)::bigint AND NOT (i.restore_locked OR i.upgrade_failed_locked OR i.issuance_locked)
  AND a.org_id = sqlc.arg(org_id) AND a.project_id = sqlc.arg(project_id) AND a.environment_id = sqlc.arg(environment_id)
  AND a.id = sqlc.arg(application_id) AND a.generation = sqlc.arg(application_generation) AND a.archived_at IS NULL
  AND r.id = sqlc.arg(registry_id) AND r.generation = sqlc.arg(registry_generation)
  AND v.id = sqlc.arg(pull_version_id) AND v.purpose = 'registry-pull' AND v.revoked_at IS NULL
  AND s.project_id IS NULL AND s.environment_id IS NULL AND s.archived_at IS NULL AND NOT s.needs_review;
