-- +goose Up
SET LOCAL search_path = codename, pg_catalog;

GRANT SELECT (finished_at) ON operations TO codename_recovery;
REVOKE INSERT ON observation_stream_entries FROM codename_recovery;
GRANT INSERT (org_id, project_id, environment_id, application_id, operation_id, phase, observed_at)
    ON observation_stream_entries TO codename_recovery;

-- The existing invoker trigger emits this row directly inside the operations
-- phase transition. The recovery login cannot append observations on its own.
ALTER POLICY recovery_provider_handover ON observation_stream_entries
    WITH CHECK (pg_trigger_depth() = 1 AND phase = 'Failed' AND log_id IS NULL AND project_id IS NULL
        AND environment_id IS NULL AND application_id IS NULL AND service_id IS NULL
        AND EXISTS (SELECT FROM operations o
            WHERE o.org_id = observation_stream_entries.org_id AND o.id = observation_stream_entries.operation_id
                AND o.phase = 'Failed' AND o.failure_class = 'external_manual_handover'
                AND o.finished_at = observation_stream_entries.observed_at));

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;

ALTER POLICY recovery_provider_handover ON observation_stream_entries
    WITH CHECK (phase = 'Failed' AND log_id IS NULL AND project_id IS NULL AND environment_id IS NULL
        AND application_id IS NULL AND service_id IS NULL AND EXISTS (SELECT FROM operations o
            WHERE o.org_id = observation_stream_entries.org_id AND o.id = observation_stream_entries.operation_id
                AND o.phase = 'Failed' AND o.failure_class = 'external_manual_handover'));

REVOKE INSERT (org_id, project_id, environment_id, application_id, operation_id, phase, observed_at)
    ON observation_stream_entries FROM codename_recovery;
GRANT INSERT ON observation_stream_entries TO codename_recovery;
REVOKE SELECT (finished_at) ON operations FROM codename_recovery;
