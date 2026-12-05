-- name: LockStepOperation :one
SELECT i.trust_generation::bigint AS trust_generation,
    (guard.hard_lock OR i.issuance_lock_reason IS NOT DISTINCT FROM 'cp-history-regressed')::boolean AS writes_locked,
    (NOT guard.hard_lock AND i.issuance_lock_reason IS NOT DISTINCT FROM 'cp-history-regressed')::boolean AS reports_only,
       o.phase, o.reason, o.cancel_requested_at, o.finished_at, o.retry_at, o.failure_class, o.executor_wait_count
FROM operations AS o
JOIN organizations AS org ON org.id = o.org_id
JOIN installations AS i ON i.id = org.installation_id
CROSS JOIN LATERAL (
    SELECT i.restore_locked OR i.upgrade_failed_locked
        OR EXISTS (SELECT FROM recovery_states r WHERE r.installation_id = i.id AND r.stage <> 'unlocked') AS hard_lock
) AS guard
WHERE o.org_id = sqlc.arg(org_id) AND o.id = sqlc.arg(operation_id)
    AND o.trust_generation = sqlc.arg(trust_generation)::bigint AND i.id = sqlc.arg(installation_id)
FOR UPDATE OF o;

-- name: LockStepSigning :exec
SELECT pg_advisory_xact_lock(hashtextextended('codename.sign-step:' ||
    sqlc.arg(org_id)::uuid::text || '/' || sqlc.arg(operation_id)::uuid::text || '/' || sqlc.arg(step_no)::int::text, 0));

-- name: LockStep :one
SELECT attempt, lease_holder, lease_fence::bigint, lease_expires_at, work_digest::bytea, completed_at, agent_id, target_id,
       coalesce(lease_expires_at > clock_timestamp(), false)::boolean AS lease_live,
       EXISTS (SELECT FROM step_signing_intents AS intent
               WHERE (intent.org_id, intent.operation_id, intent.step_no, intent.attempt)
                   = (s.org_id, s.operation_id, s.step_no, s.attempt)) AS intent_exists,
       EXISTS (SELECT FROM signed_envelopes AS signed
               WHERE (signed.org_id, signed.operation_id, signed.step_no)
                   = (s.org_id, s.operation_id, s.step_no)) AS signed_exists
FROM operation_steps AS s
WHERE s.org_id = sqlc.arg(org_id) AND s.operation_id = sqlc.arg(operation_id) AND s.step_no = sqlc.arg(step_no)
FOR UPDATE;

-- name: HasCompletedWorkStep :one
SELECT EXISTS (SELECT FROM work_receipts r
    WHERE (r.org_id,r.operation_id,r.step_no)=(sqlc.arg(org_id)::uuid,sqlc.arg(operation_id)::uuid,sqlc.arg(step_no)::integer)
      AND r.phase='Completed');

-- name: AcquireStep :one
UPDATE operation_steps AS s
SET lease_holder = sqlc.arg(holder_id), lease_fence = lease_fence + 1, attempt = attempt + 1,
    lease_expires_at = clock_timestamp() + interval '1 microsecond' * sqlc.arg(ttl_micros)::double precision
WHERE s.org_id = sqlc.arg(org_id) AND s.operation_id = sqlc.arg(operation_id) AND s.step_no = sqlc.arg(step_no)
    AND completed_at IS NULL AND (lease_expires_at IS NULL OR lease_expires_at <= clock_timestamp())
    AND NOT EXISTS (SELECT FROM work_receipts r
      WHERE (r.org_id,r.operation_id,r.step_no)=(sqlc.arg(org_id)::uuid,sqlc.arg(operation_id)::uuid,sqlc.arg(step_no)::integer)
        AND r.phase='Completed')
RETURNING lease_fence::bigint, attempt, lease_expires_at, work_digest::bytea;

-- name: RenewStep :one
UPDATE operation_steps
SET lease_expires_at = clock_timestamp() + interval '1 microsecond' * sqlc.arg(ttl_micros)::double precision
WHERE org_id = sqlc.arg(org_id) AND operation_id = sqlc.arg(operation_id) AND step_no = sqlc.arg(step_no)
    AND lease_holder = sqlc.arg(holder_id) AND lease_fence = sqlc.arg(fence)::bigint
    AND attempt = sqlc.arg(attempt) AND work_digest = sqlc.arg(digest)::bytea
    AND lease_expires_at = sqlc.arg(expires_at) AND lease_expires_at > clock_timestamp() AND completed_at IS NULL
RETURNING lease_expires_at;

-- name: FinishStep :execrows
UPDATE operation_steps
SET completed_at = CASE WHEN sqlc.arg(finished)::boolean THEN clock_timestamp() END,
    lease_holder = NULL, lease_expires_at = NULL
WHERE org_id = sqlc.arg(org_id) AND operation_id = sqlc.arg(operation_id) AND step_no = sqlc.arg(step_no)
    AND lease_holder = sqlc.arg(holder_id) AND lease_fence = sqlc.arg(fence)::bigint
    AND attempt = sqlc.arg(attempt) AND work_digest = sqlc.arg(digest)::bytea
    AND lease_expires_at = sqlc.arg(expires_at) AND lease_expires_at > clock_timestamp() AND completed_at IS NULL;

-- name: SettleStepOperation :exec
UPDATE operations
SET phase = sqlc.arg(phase), reason = sqlc.narg(reason), retry_at = NULL,
    failure_class = CASE WHEN failure_class = 'platform_executor_unavailable' THEN NULL ELSE failure_class END,
    finished_at = CASE WHEN sqlc.arg(phase)::operation_phase IN ('Succeeded','Failed','Cancelled','PartiallyApplied')
                       THEN clock_timestamp() END
WHERE org_id = sqlc.arg(org_id) AND id = sqlc.arg(operation_id);

-- name: RecordEdgeExecutionStatus :exec
UPDATE operations
SET phase=sqlc.arg(phase), failure_class=sqlc.arg(failure_class), retry_at=sqlc.narg(retry_at),
    finished_at=CASE WHEN sqlc.arg(phase)::operation_phase='Failed' THEN clock_timestamp() END
WHERE org_id=sqlc.arg(org_id) AND id=sqlc.arg(operation_id);

-- name: RecordBuildFailure :exec
WITH failed AS (
    UPDATE operations op
    SET phase='Failed',failure_class=sqlc.arg(failure_class),retry_at=NULL,finished_at=clock_timestamp()
    WHERE op.org_id=sqlc.arg(target_org_id) AND op.id=sqlc.arg(operation_id) AND op.phase IN ('Queued','Resolve','Build','Publish','RetryWait')
    RETURNING op.org_id,op.id,op.project_id,op.environment_id,op.finished_at
), event AS (
    SELECT *,gen_random_uuid() AS event_id,'/api/v1/operations/' || id::text AS source,
           'example.codename.operation.failed'::text AS event_type
    FROM failed WHERE sqlc.arg(code)::text <> ''
)
INSERT INTO domain_events(org_id,id,project_id,environment_id,event_type,source,occurred_at,payload)
SELECT org_id,event_id,project_id,environment_id,event_type,source,finished_at,
       jsonb_build_object('specversion','1.0','id',event_id,'type',event_type,'source',source,'time',finished_at,
           'data',jsonb_build_object('subjectRef',jsonb_build_object('kind','Operation','uid',id),
                                    'operationRef',id,'reason',sqlc.arg(code)::text))
FROM event;

-- name: IncrementExecutorWait :exec
UPDATE operations SET executor_wait_count=executor_wait_count+1 WHERE org_id=sqlc.arg(org_id) AND id=sqlc.arg(operation_id);

-- name: ExecutorWaitInFlight :one
SELECT (EXISTS (SELECT FROM signed_envelopes e WHERE e.org_id=sqlc.arg(org_id) AND e.operation_id=sqlc.arg(operation_id))
    OR EXISTS (SELECT FROM operation_steps s WHERE s.org_id=sqlc.arg(org_id) AND s.operation_id=sqlc.arg(operation_id)
        AND (s.completed_at IS NOT NULL OR s.lease_expires_at>clock_timestamp() OR s.provider_attempt_started_at IS NOT NULL)))::boolean AS in_flight;

-- name: RecordVerifiedReceipt :execrows
INSERT INTO work_receipts (
    org_id, operation_id, step_no, work_digest, sequence_no, attempt, agent_id, target_id, phase,
    observed_generation, result_code, report_counter, report_content_digest, report_digest,
    report_signing_bytes, report_key_id, report_signature
)
SELECT i.org_id, i.operation_id, i.step_no, i.work_digest, i.sequence_no, i.attempt, i.agent_id, i.target_id,
       sqlc.arg(phase), sqlc.arg(observed_generation)::bigint, sqlc.narg(result_code), sqlc.arg(report_counter)::bigint,
       sqlc.arg(content_digest)::bytea, sha256(sqlc.arg(signing_bytes)::bytea), sqlc.arg(signing_bytes)::bytea,
       sqlc.arg(key_id), sqlc.arg(signature)
FROM step_signing_intents AS i
JOIN signed_envelopes AS e ON (e.org_id, e.operation_id, e.step_no, e.sequence_no) = (i.org_id, i.operation_id, i.step_no, i.sequence_no)
JOIN agent_progress_checkpoints AS p ON (p.org_id, p.agent_id) = (i.org_id, i.agent_id)
JOIN agents AS a ON (a.org_id, a.id) = (i.org_id, i.agent_id)
WHERE i.org_id = sqlc.arg(org_id) AND i.operation_id = sqlc.arg(operation_id) AND i.step_no = sqlc.arg(step_no)
    AND i.sequence_no = sqlc.arg(envelope_sequence)::bigint AND i.target_id = sqlc.arg(target_id)
    AND i.attempt = sqlc.arg(attempt) AND i.lease_fence = sqlc.arg(fence)::bigint AND i.work_digest = sqlc.arg(digest)::bytea
    AND i.trust_generation = sqlc.arg(trust_generation)::bigint AND i.agent_id = sqlc.arg(agent_id)
    AND i.enrollment_generation = sqlc.arg(enrollment_generation)::bigint
    AND (p.active_session_id = sqlc.arg(session_id) OR (
        p.renewal_replay_session = sqlc.arg(session_id) AND p.renewal_replay_for = p.active_session_id
        AND p.renewal_replay_until > statement_timestamp()
        AND sqlc.arg(report_counter)::bigint > p.renewal_replay_after
        AND sqlc.arg(report_counter)::bigint <= p.renewal_replay_through
    ))
    AND p.trust_generation = i.trust_generation
    AND p.enrollment_generation = i.enrollment_generation
    AND a.trust_generation = i.trust_generation AND a.enrollment_generation = i.enrollment_generation
    AND a.revoked_at IS NULL
    AND i.resource_id = sqlc.arg(resource_id) AND i.resource_fence = sqlc.arg(resource_fence)::bigint
    AND (sqlc.arg(phase)::text <> 'Completed' OR i.resource_generation = sqlc.arg(observed_generation)::bigint)
ON CONFLICT (org_id, operation_id, step_no, sequence_no, phase) DO NOTHING;

-- name: FindCommittedReceipt :one
SELECT report_content_digest::bytea AS content_digest
FROM work_receipts
WHERE org_id = sqlc.arg(org_id) AND operation_id = sqlc.arg(operation_id) AND step_no = sqlc.arg(step_no)
    AND sequence_no = sqlc.arg(envelope_sequence)::bigint AND phase = sqlc.arg(phase);

-- name: ExpiredAcknowledgements :many
SELECT o.id, o.trust_generation::bigint AS trust_generation, s.step_no, s.attempt, s.work_digest::bytea AS work_digest
FROM operations AS o
JOIN operation_steps AS s ON (s.org_id, s.operation_id) = (o.org_id, o.id)
JOIN step_signing_intents AS i ON (i.org_id, i.operation_id, i.step_no, i.attempt, i.lease_fence)
    = (s.org_id, s.operation_id, s.step_no, s.attempt, s.lease_fence)
JOIN signed_envelopes AS e ON (e.org_id, e.operation_id, e.step_no, e.sequence_no) = (i.org_id, i.operation_id, i.step_no, i.sequence_no)
WHERE o.org_id = sqlc.arg(org_id) AND (sqlc.narg(operation_id)::uuid IS NULL OR o.id = sqlc.narg(operation_id)::uuid)
    AND o.phase NOT IN ('Held', 'Cancelling') AND o.cancel_requested_at IS NULL AND o.finished_at IS NULL
    AND s.completed_at IS NULL AND e.signed_at <= clock_timestamp() - interval '60 seconds'
    AND NOT EXISTS (SELECT FROM work_receipts AS r
        WHERE (r.org_id, r.operation_id, r.step_no, r.sequence_no) = (e.org_id, e.operation_id, e.step_no, e.sequence_no)
          AND (r.phase <> 'Accepted' OR clock_timestamp() < i.expires_at + CASE WHEN i.authorized_action = 'RunBuild'
            THEN interval '20 minutes 5 seconds' ELSE interval '35 seconds' END))
ORDER BY o.id, s.step_no LIMIT 16;

-- name: InsertWorkStep :exec
INSERT INTO operation_steps (org_id, operation_id, step_no, work_digest, target_id, agent_id)
VALUES (sqlc.arg(org_id), sqlc.arg(operation_id), sqlc.arg(step_no), sqlc.arg(digest)::bytea,
    sqlc.narg(target_id), sqlc.narg(agent_id))
ON CONFLICT (org_id, operation_id, step_no) DO NOTHING;

-- name: FinishVerifiedStep :execrows
UPDATE operation_steps AS s
SET completed_at = CASE WHEN sqlc.arg(finished)::boolean THEN clock_timestamp() END,
    lease_holder = NULL, lease_expires_at = NULL
WHERE s.org_id = sqlc.arg(org_id) AND s.operation_id = sqlc.arg(operation_id) AND s.step_no = sqlc.arg(step_no)
    AND s.lease_fence = sqlc.arg(fence)::bigint AND s.attempt = sqlc.arg(attempt)
    AND s.work_digest = sqlc.arg(digest)::bytea AND s.completed_at IS NULL
    AND (s.lease_expires_at IS NOT NULL OR EXISTS (
        SELECT FROM work_receipts r
        WHERE (r.org_id, r.operation_id, r.step_no, r.work_digest)
            = (s.org_id, s.operation_id, s.step_no, s.work_digest)
            AND (r.phase='Completed' OR (r.phase='Rejected' AND r.attempt=s.attempt))
    ));
