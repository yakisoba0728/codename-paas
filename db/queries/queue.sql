-- name: BindWorkerScope :exec
SELECT set_config('app.org_id', sqlc.arg(org_id)::uuid::text, true),
       set_config('app.installation_id', sqlc.arg(installation_id)::uuid::text, true);

-- name: BindInstallation :exec
SELECT set_config('app.installation_id', sqlc.arg(installation_id)::uuid::text, true);

-- name: ShareTrustLock :exec
SELECT pg_advisory_xact_lock_shared(hashtextextended('codename.trust:' || sqlc.arg(installation_id)::uuid::text, 0));

-- name: InsertStepNotice :execrows
INSERT INTO outbox (org_id, id, operation_id, event_kind, dedup_key, payload, trust_generation)
SELECT o.org_id, sqlc.arg(outbox_id), o.id, 'operation.step',
       o.id::text || '/' || sqlc.arg(step_no)::integer::text,
       jsonb_build_object('step_no', sqlc.arg(step_no)::integer), o.trust_generation
FROM operations AS o
WHERE o.org_id = sqlc.arg(org_id) AND o.id = sqlc.arg(operation_id)
    AND o.trust_generation = sqlc.arg(trust_generation)::bigint;

-- name: BindTenantInstallation :exec
SELECT set_config('app.installation_id', installation_id::text, true)
FROM organizations WHERE id = sqlc.arg(org_id);

-- name: ScheduleDispatchOrg :exec
INSERT INTO dispatch_organizations (org_id, installation_id, next_check_at)
SELECT id, installation_id, clock_timestamp() FROM organizations WHERE id = sqlc.arg(org_id)
ON CONFLICT (org_id) DO UPDATE SET next_check_at = LEAST(dispatch_organizations.next_check_at, excluded.next_check_at);

-- name: LockPendingNotice :one
SELECT pending.operation_id, (pending.payload->>'step_no')::integer AS step_no, pending.trust_generation::bigint AS trust_generation,
       EXISTS (SELECT FROM operations o WHERE o.org_id = pending.org_id AND o.id = pending.operation_id
           AND o.action IN ('planBackupCreate', 'planBackupVerify'))::boolean AS backup_job,
       EXISTS (SELECT FROM operations o WHERE o.org_id = pending.org_id AND o.id = pending.operation_id
           AND (o.action IN ('planProviderAccountConnect','planTunnelConnect','planTunnelDelete','planTunnelRotate')
              OR (o.action='planServerAdd' AND EXISTS (SELECT FROM provider_tailnet_work t
                  WHERE (t.org_id,t.operation_id)=(o.org_id,o.id)))))::boolean AS provider_job
FROM outbox pending
WHERE pending.org_id = sqlc.arg(org_id) AND pending.id = sqlc.arg(outbox_id) AND pending.event_kind = 'operation.step'
    AND pending.published_at IS NULL AND pending.visible_at <= clock_timestamp()
FOR UPDATE OF pending;

-- name: PublishNotice :execrows
UPDATE outbox SET published_at = clock_timestamp()
WHERE org_id = sqlc.arg(org_id) AND id = sqlc.arg(outbox_id) AND published_at IS NULL;

-- name: TakeDispatchOrg :one
WITH due AS (
    SELECT org_id FROM dispatch_organizations
    WHERE next_check_at <= clock_timestamp()
    ORDER BY next_check_at, org_id LIMIT 1 FOR UPDATE SKIP LOCKED
)
UPDATE dispatch_organizations AS d
SET next_check_at = clock_timestamp() + interval '1 second' * sqlc.arg(delay_seconds)::double precision
FROM due WHERE d.org_id = due.org_id
RETURNING d.org_id;

-- name: PendingStepNotices :many
SELECT id FROM outbox
WHERE org_id = sqlc.arg(org_id) AND event_kind = 'operation.step'
    AND published_at IS NULL AND visible_at <= clock_timestamp()
ORDER BY visible_at, id LIMIT 64;

-- name: InsertReceiptFrame :exec
INSERT INTO receipt_inbox (org_id, frame) VALUES (sqlc.arg(org_id), sqlc.arg(frame));

-- name: LockReceiptFrame :one
-- MarkReceiptProcessed uses the transaction timestamp under the worker UPDATE policy.
SELECT id, frame FROM receipt_inbox
WHERE org_id = sqlc.arg(org_id) AND processed_at IS NULL AND received_at <= now()
ORDER BY received_at, id LIMIT 1 FOR UPDATE SKIP LOCKED;

-- name: MarkReceiptProcessed :execrows
UPDATE receipt_inbox SET processed_at = now()
WHERE org_id = sqlc.arg(org_id) AND id = sqlc.arg(inbox_id) AND processed_at IS NULL;

-- name: DeleteExpiredReceiptFrames :execrows
-- Row locks in the selection would apply the UPDATE policy, which hides processed frames.
WITH expired AS (
    SELECT candidate.org_id, candidate.id FROM receipt_inbox AS candidate
    WHERE candidate.org_id = sqlc.arg(org_id) AND candidate.processed_at < now() - interval '24 hours'
    ORDER BY candidate.processed_at, candidate.id LIMIT 64
)
DELETE FROM receipt_inbox AS inbox
USING expired
WHERE (inbox.org_id, inbox.id) = (expired.org_id, expired.id);

-- name: AuditRejectedReceipt :exec
INSERT INTO audit_events (org_id, public_id, request_id, action, result, safe_fields)
VALUES (sqlc.arg(org_id), gen_random_uuid(), sqlc.arg(inbox_id), 'agent.receipt', 'denied', '{"code":"E-AGENT-003"}');

-- name: AuditRejectedInventory :execrows
-- A counted summary has its own inbox key so a sampled denial cannot hide the count.
INSERT INTO audit_events (org_id, public_id, subject_actor, request_id, action, result, safe_fields)
SELECT inbox.org_id,
       CASE WHEN sqlc.narg(agent_id)::uuid IS NULL OR sqlc.arg(suppressed)::bigint > 0 THEN inbox.id ELSE
         left(encode(sha256(convert_to(concat('agent.inventory:', sqlc.narg(agent_id)::uuid, ':',
              sqlc.arg(source)::text, ':', sqlc.arg(reason)::text, ':',
              to_char(inbox.received_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24')), 'UTF8')), 'hex'), 32)::uuid
       END,
       sqlc.narg(agent_id)::uuid, inbox.id, 'agent.inventory', 'denied',
       jsonb_build_object('code', 'E-AGENT-003', 'reason', sqlc.arg(reason)::text,
         'source', sqlc.arg(source)::text, 'count', 1 + sqlc.arg(suppressed)::bigint,
         'suppressed', sqlc.arg(suppressed)::bigint,
         'agent_registered', EXISTS (SELECT FROM agents a WHERE a.org_id = inbox.org_id AND a.id = sqlc.narg(agent_id)::uuid))
FROM receipt_inbox inbox
WHERE inbox.org_id = sqlc.arg(org_id) AND inbox.id = sqlc.arg(inbox_id)
ON CONFLICT DO NOTHING;
