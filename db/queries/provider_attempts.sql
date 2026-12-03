-- name: ReadProviderAttempt :one
SELECT provider_attempt_started_at
FROM operation_steps WHERE org_id=$1 AND operation_id=$2 AND step_no=$3;

-- name: BeginProviderAttempt :one
UPDATE operation_steps SET provider_attempt=attempt,provider_attempt_started_at=clock_timestamp()
WHERE org_id=$1 AND operation_id=$2 AND step_no=$3 AND completed_at IS NULL
    AND provider_attempt IS DISTINCT FROM attempt
RETURNING provider_attempt_started_at;

-- name: ClearProviderAttempt :execrows
UPDATE operation_steps SET provider_attempt=NULL,provider_attempt_started_at=NULL
WHERE org_id=$1 AND operation_id=$2 AND step_no=$3 AND completed_at IS NULL AND provider_attempt=attempt;

-- name: ResumeTailnetProviderWork :execrows
UPDATE operations o SET phase='Queued',reason=NULL,retry_at=NULL
FROM provider_tailnet_work w, operation_steps s, organizations z, installations i
WHERE (o.org_id,o.id)=(w.org_id,w.operation_id)
    AND (o.org_id,o.id)=(s.org_id,s.operation_id) AND s.step_no=1
    AND o.org_id=sqlc.arg(org_id) AND o.id=sqlc.arg(operation_id) AND o.trust_generation=sqlc.arg(trust_generation)::bigint AND o.trust_generation=i.trust_generation
    AND z.id=o.org_id AND i.id=z.installation_id AND i.id=sqlc.arg(installation_id) AND o.policy_generation=z.policy_generation
    AND NOT i.restore_locked AND NOT i.upgrade_failed_locked AND NOT i.issuance_locked
    AND o.action='planServerAdd' AND o.phase='Held' AND o.reason='result-unknown' AND o.finished_at IS NULL
    AND o.cancel_requested_at IS NULL AND s.completed_at IS NULL
    AND (COALESCE(s.provider_attempt_started_at,s.tailnet_issue_started_at)+interval '11 minutes'<=clock_timestamp()
         OR EXISTS (SELECT FROM tailnet_join_material m WHERE (m.org_id,m.operation_id)=(o.org_id,o.id)));
