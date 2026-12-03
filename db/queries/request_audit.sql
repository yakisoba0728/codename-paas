-- name: RecordInstallationRequestAudit :exec
SELECT record_installation_request_audit(
    sqlc.arg(request_id)::uuid, sqlc.arg(action)::text, sqlc.arg(result)::text, sqlc.arg(safe_fields)::jsonb,
    sqlc.arg(listener)::text, sqlc.arg(reason)::text, sqlc.narg(source_ip)::inet, sqlc.narg(credential_id)::uuid
);

-- name: RecordOrganizationRequestAudit :exec
INSERT INTO audit_events (org_id, public_id, subject_actor, request_id, action, result, safe_fields)
SELECT sqlc.arg(org_id), gen_random_uuid(), sqlc.narg(subject_actor), sqlc.arg(request_id),
    sqlc.arg(action), sqlc.arg(result), sqlc.arg(safe_fields)
WHERE NOT EXISTS (
    SELECT FROM audit_events WHERE org_id = sqlc.arg(org_id) AND request_id = sqlc.arg(request_id)
);

-- name: SummarizeRevokedOrganizationCredential :exec
SELECT summarize_revoked_organization_credential(sqlc.arg(request_id)::uuid, sqlc.arg(credential_id)::uuid);

-- name: TokenOrganizationInstallation :one
SELECT installation_id FROM organizations WHERE id = $1;
