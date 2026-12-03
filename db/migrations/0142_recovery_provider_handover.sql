-- +goose Up
SET LOCAL search_path = codename, pg_catalog;

-- D-057 correction (QA20-005): the local operator closes a result-unknown
-- recovery-provider-reissue by manual handover with an audited reason before
-- excluding the account. The recovery login may only move such an operation of
-- the generation in awaiting-providers from Held(result-unknown) to Failed.
GRANT SELECT (id, reason, failure_class) ON operations TO codename_recovery;
GRANT UPDATE (phase, reason, retry_at, failure_class, finished_at) ON operations TO codename_recovery;
CREATE POLICY recovery_provider_handover ON operations AS RESTRICTIVE FOR UPDATE TO codename_recovery
    USING (action = 'recovery-provider-reissue' AND phase = 'Held' AND reason = 'result-unknown'
        AND EXISTS (SELECT FROM recovery_states r
            WHERE r.stage = 'awaiting-providers' AND r.trust_generation = operations.trust_generation))
    WITH CHECK (phase = 'Failed' AND reason IS NULL AND retry_at IS NULL
        AND failure_class = 'external_manual_handover' AND finished_at IS NOT NULL);

-- The phase trigger records that transition, and only it, in the observation stream.
ALTER POLICY tenant_scope ON observation_stream_entries TO codename_api, codename_worker, codename_recovery;
CREATE POLICY recovery_provider_handover ON observation_stream_entries AS RESTRICTIVE FOR INSERT TO codename_recovery
    WITH CHECK (phase = 'Failed' AND log_id IS NULL AND project_id IS NULL AND environment_id IS NULL
        AND application_id IS NULL AND service_id IS NULL AND EXISTS (SELECT FROM operations o
            WHERE o.org_id = observation_stream_entries.org_id AND o.id = observation_stream_entries.operation_id
                AND o.phase = 'Failed' AND o.failure_class = 'external_manual_handover'));
GRANT INSERT ON observation_stream_entries TO codename_recovery;
GRANT USAGE ON SEQUENCE observation_stream_entries_position_seq TO codename_recovery;

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;

REVOKE USAGE ON SEQUENCE observation_stream_entries_position_seq FROM codename_recovery;
REVOKE INSERT ON observation_stream_entries FROM codename_recovery;
DROP POLICY recovery_provider_handover ON observation_stream_entries;
ALTER POLICY tenant_scope ON observation_stream_entries TO codename_api, codename_worker;
DROP POLICY recovery_provider_handover ON operations;
REVOKE UPDATE (phase, reason, retry_at, failure_class, finished_at) ON operations FROM codename_recovery;
REVOKE SELECT (id, reason, failure_class) ON operations FROM codename_recovery;
