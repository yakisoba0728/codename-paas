-- name: FindDueCancellations :many
SELECT o.id, o.trust_generation::bigint AS trust_generation
FROM operations o
JOIN organizations org ON org.id = o.org_id
JOIN installations i ON i.id = org.installation_id
WHERE o.org_id = sqlc.arg(org_id) AND o.phase = 'Cancelling' AND o.finished_at IS NULL
  AND i.id = sqlc.arg(installation_id) AND i.trust_generation = o.trust_generation
  AND NOT i.restore_locked AND NOT i.upgrade_failed_locked AND i.issuance_lock_reason IS DISTINCT FROM 'cp-history-regressed'
  AND (sqlc.narg(id)::uuid IS NULL OR o.id = sqlc.narg(id))
  AND NOT EXISTS (
      SELECT FROM operation_steps s WHERE s.org_id = o.org_id AND s.operation_id = o.id
      AND s.agent_id IS NULL AND s.completed_at IS NULL AND s.lease_expires_at > clock_timestamp()
  )
  AND NOT EXISTS (
      SELECT FROM signed_envelopes e JOIN step_signing_intents intent USING (org_id, operation_id, step_no, sequence_no)
      WHERE e.org_id = o.org_id AND e.operation_id = o.id
      AND intent.expires_at + CASE WHEN intent.authorized_action = 'RunBuild' THEN interval '20 minutes 5 seconds'
                              ELSE interval '35 seconds' END > clock_timestamp()
      AND NOT EXISTS (
          SELECT FROM work_receipts r WHERE r.org_id = e.org_id AND r.operation_id = e.operation_id
            AND r.step_no = e.step_no AND r.sequence_no = e.sequence_no AND r.phase IN ('Completed', 'Rejected')
      )
  )
ORDER BY o.cancel_requested_at, o.id LIMIT 16;

-- name: CancellationEvidence :one
SELECT (EXISTS (
        SELECT FROM signed_envelopes e JOIN step_signing_intents i USING (org_id,operation_id,step_no,sequence_no)
        WHERE (e.org_id, e.operation_id) = (o.org_id, o.id)
          AND NOT EXISTS (
              SELECT FROM work_receipts r
              WHERE (r.org_id, r.operation_id, r.step_no) = (e.org_id, e.operation_id, e.step_no)
                AND (r.phase='Completed' OR (r.sequence_no=e.sequence_no AND r.phase='Rejected'))
          ) AND NOT (
              NOT EXISTS (SELECT FROM work_receipts r
                  WHERE (r.org_id,r.operation_id,r.step_no,r.sequence_no)=(i.org_id,i.operation_id,i.step_no,i.sequence_no))
              AND EXISTS (SELECT FROM agent_progress_checkpoints c
                  WHERE (c.org_id,c.agent_id,c.trust_generation,c.enrollment_generation)=
                        (i.org_id,i.agent_id,i.trust_generation,i.enrollment_generation)
                    AND c.journal_proven_at > i.expires_at + interval '5 seconds')
          )
    ) OR EXISTS (
        SELECT FROM release_command_runs c WHERE (c.org_id, c.operation_id) = (o.org_id, o.id)
          AND c.phase IN ('Pending', 'ResultUnknown')
    ) OR EXISTS (
        SELECT FROM operation_steps s WHERE (s.org_id, s.operation_id) = (o.org_id, o.id)
          AND s.provider_attempt_started_at IS NOT NULL AND s.completed_at IS NULL
    ))::boolean AS unresolved,
    (EXISTS (
        SELECT FROM operation_steps s WHERE (s.org_id, s.operation_id) = (o.org_id, o.id)
          AND s.agent_id IS NULL AND s.completed_at IS NOT NULL
    ) OR EXISTS (
        SELECT FROM work_receipts r WHERE (r.org_id, r.operation_id) = (o.org_id, o.id)
          AND r.phase = 'Completed' AND r.result_code IS NULL
    ) OR EXISTS (
        SELECT FROM release_command_runs c WHERE (c.org_id, c.operation_id) = (o.org_id, o.id)
          AND c.phase = 'Succeeded'
    ) OR EXISTS (
        SELECT FROM release_target_states t WHERE (t.org_id, t.release_id) = (o.org_id, o.release_id)
          AND t.phase IN ('Prepare','Verify','Shift','Drain','Ready')
    ))::boolean AS applied,
    (EXISTS (SELECT FROM releases r WHERE r.org_id = o.org_id AND r.id = o.release_id
             AND r.phase = 'Ready' AND r.generation = r.observed_generation AND r.revision_id = r.active_revision_id)
     AND EXISTS (SELECT FROM operation_steps s WHERE s.org_id = o.org_id AND s.operation_id = o.id
                 AND s.agent_id IS NOT NULL AND s.completed_at IS NOT NULL)
     AND NOT EXISTS (
         SELECT FROM operation_steps s WHERE s.org_id = o.org_id AND s.operation_id = o.id AND s.attempt > 0
           AND (s.completed_at IS NULL OR (s.agent_id IS NOT NULL AND NOT EXISTS (
               SELECT FROM work_receipts r WHERE r.org_id = s.org_id AND r.operation_id = s.operation_id
                 AND r.step_no = s.step_no AND r.attempt = s.attempt AND r.work_digest = s.work_digest
                 AND r.agent_id = s.agent_id AND r.target_id = s.target_id AND r.phase = 'Completed' AND r.result_code IS NULL
           )))
     ))::boolean AS succeeded
FROM operations o
WHERE o.org_id = sqlc.arg(org_id) AND o.id = sqlc.arg(id) AND o.phase = 'Cancelling';

-- name: SettleCancellation :execrows
UPDATE operations o
SET phase = sqlc.arg(next_phase)::operation_phase, reason = sqlc.narg(reason),
    finished_at = CASE WHEN sqlc.arg(next_phase)::operation_phase IN ('Cancelled', 'PartiallyApplied', 'Succeeded') THEN clock_timestamp() ELSE NULL END,
    retry_at = NULL
WHERE o.org_id = sqlc.arg(org_id) AND o.id = sqlc.arg(id) AND o.phase = 'Cancelling' AND o.cancel_requested_at IS NOT NULL;

-- name: AuditCancellation :exec
INSERT INTO audit_events (org_id, public_id, subject_actor, operation_id, request_id, action, result, safe_fields)
SELECT o.org_id, gen_random_uuid(), o.actor_id, o.id, o.id, 'operation.cancel',
       CASE WHEN o.phase IN ('Cancelled', 'PartiallyApplied', 'Succeeded') THEN 'completed' ELSE 'allowed' END,
       jsonb_build_object('phase', o.phase::text, 'reason', o.reason)
FROM operations o WHERE o.org_id = sqlc.arg(org_id) AND o.id = sqlc.arg(id);

-- name: OperationCancellationRequested :one
SELECT (o.cancel_requested_at IS NOT NULL OR o.finished_at IS NOT NULL OR o.phase = 'Held')::boolean AS stopped
FROM operations o JOIN organizations org ON org.id = o.org_id
WHERE o.org_id = sqlc.arg(org_id) AND o.id = sqlc.arg(id) AND o.trust_generation = sqlc.arg(trust_generation)::bigint
  AND org.installation_id = sqlc.arg(installation_id);

-- name: LockCancellation :one
SELECT o.id
FROM operations o JOIN organizations org ON org.id = o.org_id
JOIN installations i ON i.id = org.installation_id
WHERE o.org_id = sqlc.arg(org_id) AND o.id = sqlc.arg(id) AND o.trust_generation = sqlc.arg(trust_generation)::bigint
    AND i.id = sqlc.arg(installation_id) AND i.trust_generation = o.trust_generation
    AND NOT i.restore_locked AND NOT i.upgrade_failed_locked AND i.issuance_lock_reason IS DISTINCT FROM 'cp-history-regressed'
    AND o.phase = 'Cancelling' AND o.finished_at IS NULL
FOR UPDATE OF o SKIP LOCKED;
