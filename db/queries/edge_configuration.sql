-- name: NotificationPlanSubject :one
SELECT id, generation::bigint FROM notification_channels WHERE org_id = $1 AND name = $2;

-- name: SetNotificationChannel :execrows
INSERT INTO notification_channels (org_id,id,name,endpoint,event_types,credential_version_id)
VALUES (sqlc.arg(org_id),sqlc.arg(id),sqlc.arg(name),sqlc.arg(endpoint),sqlc.arg(event_types),sqlc.narg(credential_version_id))
ON CONFLICT (org_id,name) DO UPDATE SET
    endpoint=excluded.endpoint, event_types=excluded.event_types, credential_version_id=excluded.credential_version_id,
    generation=notification_channels.generation+1
WHERE notification_channels.generation=sqlc.arg(base_generation)::bigint;

-- name: ProviderAccountPlanSubject :one
SELECT id, generation::bigint, provider_type, provider_account_id
FROM provider_accounts WHERE org_id = $1 AND name = $2;

-- name: BindProviderAccount :execrows
INSERT INTO provider_accounts (org_id,id,name,provider_type,provider_account_id,credential_version_id,
                               requested_zone_refs,requested_tags)
VALUES (sqlc.arg(org_id),sqlc.arg(id),sqlc.arg(name),sqlc.arg(provider_type),sqlc.arg(provider_account_id),
        sqlc.arg(credential_version_id),sqlc.arg(requested_zone_refs),sqlc.arg(requested_tags))
ON CONFLICT (org_id,name) DO UPDATE SET credential_version_id=excluded.credential_version_id,
    requested_zone_refs=excluded.requested_zone_refs, requested_tags=excluded.requested_tags,
    active=false, scope_verified_at=NULL, scope_checked_at=NULL, scope_check_outcome=NULL, generation=provider_accounts.generation+1, updated_at=statement_timestamp()
WHERE provider_accounts.generation=sqlc.arg(base_generation)::bigint
  AND provider_accounts.provider_type=excluded.provider_type
  AND provider_accounts.provider_account_id=excluded.provider_account_id;

-- name: ScopedConfigurationCredential :one
SELECT v.id
FROM secret_versions v JOIN secret_refs r ON (r.org_id,r.id)=(v.org_id,v.secret_id)
WHERE v.org_id = $1 AND v.id = $2 AND v.purpose = $3 AND v.revoked_at IS NULL
    AND r.archived_at IS NULL AND NOT r.needs_review
    AND r.project_id IS NULL AND r.environment_id IS NULL;

-- name: ReadNotificationPlanTarget :one
SELECT name::text, generation::bigint FROM notification_channels WHERE org_id=$1 AND id=$2;
