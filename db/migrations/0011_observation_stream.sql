-- +goose Up
SET LOCAL search_path = codename, pg_catalog;

-- Log text stays in logs. Keep the position after log removal so old cursors
-- can distinguish a retention gap from a stream with no new data.
CREATE TABLE observation_stream_entries (
    org_id uuid NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    position bigint GENERATED ALWAYS AS IDENTITY,
    project_id uuid,
    environment_id uuid,
    application_id uuid,
    service_id uuid,
    operation_id uuid,
    log_id bigint,
    phase operation_phase,
    observed_at timestamptz NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (org_id, position),
    CHECK ((phase IS NOT NULL AND operation_id IS NOT NULL AND log_id IS NULL)
        OR (phase IS NULL AND log_id IS NOT NULL AND application_id IS NOT NULL))
);
CREATE INDEX observation_stream_application ON observation_stream_entries (org_id, application_id, position);
CREATE INDEX observation_stream_operation ON observation_stream_entries (org_id, operation_id, position);
CREATE INDEX observation_stream_expiry ON observation_stream_entries (org_id, recorded_at);

-- The migrator owns these tables. The locks and temporary RLS exception are
-- transaction-scoped so existing operations cannot fall between backfill and triggers.
ALTER TABLE operations NO FORCE ROW LEVEL SECURITY;
ALTER TABLE logs NO FORCE ROW LEVEL SECURITY;

-- Existing operations have only their original and current states.
INSERT INTO observation_stream_entries
    (org_id, project_id, environment_id, application_id, operation_id, phase, observed_at)
SELECT org_id, project_id, environment_id,
       CASE WHEN subject_kind = 'Application' THEN subject_id END, id, 'Queued', created_at
FROM operations WHERE created_at >= now() - interval '7 days' OR finished_at IS NULL;

INSERT INTO observation_stream_entries
    (org_id, project_id, environment_id, application_id, service_id, operation_id, log_id, observed_at)
SELECT org_id, project_id, environment_id, application_id, service_id, operation_id, id, observed_at
FROM logs WHERE observed_at >= now() - interval '7 days' ORDER BY id;

INSERT INTO observation_stream_entries
    (org_id, project_id, environment_id, application_id, operation_id, phase, observed_at)
SELECT org_id, project_id, environment_id,
       CASE WHEN subject_kind = 'Application' THEN subject_id END, id, phase, coalesce(finished_at, created_at)
FROM operations WHERE phase <> 'Queued' AND (finished_at >= now() - interval '7 days' OR finished_at IS NULL);

ALTER TABLE operations FORCE ROW LEVEL SECURITY;
ALTER TABLE logs FORCE ROW LEVEL SECURITY;

ALTER TABLE observation_stream_entries ENABLE ROW LEVEL SECURITY;
ALTER TABLE observation_stream_entries FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON observation_stream_entries TO codename_api, codename_worker
    USING (org_id = codename.tenant_org()) WITH CHECK (org_id = codename.tenant_org());

GRANT SELECT, INSERT ON observation_stream_entries TO codename_api, codename_worker;
GRANT DELETE ON observation_stream_entries TO codename_worker;
GRANT USAGE ON SEQUENCE observation_stream_entries_position_seq TO codename_api, codename_worker;

-- +goose StatementBegin
CREATE FUNCTION append_operation_stream_entry() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, codename AS $fn$
DECLARE app uuid;
BEGIN
    IF TG_OP = 'UPDATE' AND NEW.phase = OLD.phase THEN
        RETURN NEW;
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended('codename/observations/' || NEW.org_id::text, 0));
    IF NEW.subject_kind = 'Application' THEN
        app := NEW.subject_id;
    END IF;
    IF TG_OP = 'INSERT' THEN
        INSERT INTO observation_stream_entries
            (org_id, project_id, environment_id, application_id, operation_id, phase, observed_at)
        VALUES (NEW.org_id, NEW.project_id, NEW.environment_id, app, NEW.id, 'Queued', NEW.created_at);
        IF NEW.phase = 'Queued' THEN
            RETURN NEW;
        END IF;
    END IF;
    INSERT INTO observation_stream_entries
        (org_id, project_id, environment_id, application_id, operation_id, phase, observed_at)
    VALUES (NEW.org_id, NEW.project_id, NEW.environment_id, app, NEW.id, NEW.phase, coalesce(NEW.finished_at, clock_timestamp()));
    RETURN NEW;
END;
$fn$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION append_log_stream_entry() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, codename AS $fn$
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended('codename/observations/' || NEW.org_id::text, 0));
    INSERT INTO observation_stream_entries
        (org_id, project_id, environment_id, application_id, service_id, operation_id, log_id, observed_at)
    VALUES (NEW.org_id, NEW.project_id, NEW.environment_id, NEW.application_id, NEW.service_id, NEW.operation_id, NEW.id, NEW.observed_at);
    RETURN NEW;
END;
$fn$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION prune_observation_stream_entries() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, codename AS $fn$
BEGIN
    -- Cursors expire after a day. Leave a day of tombstones beyond log retention.
    DELETE FROM observation_stream_entries
    WHERE org_id = NEW.org_id AND position IN (
        SELECT position FROM observation_stream_entries
        WHERE org_id = NEW.org_id AND recorded_at < now() - interval '8 days'
        ORDER BY recorded_at LIMIT 32
    );
    RETURN NEW;
END;
$fn$;
-- +goose StatementEnd

REVOKE EXECUTE ON FUNCTION append_operation_stream_entry(), append_log_stream_entry(),
    prune_observation_stream_entries() FROM PUBLIC;

CREATE TRIGGER observe_operation_phase AFTER INSERT OR UPDATE OF phase, cancel_requested_at ON operations
    FOR EACH ROW EXECUTE FUNCTION append_operation_stream_entry();
CREATE TRIGGER observe_inserted_log AFTER INSERT ON logs FOR EACH ROW EXECUTE FUNCTION append_log_stream_entry();
CREATE TRIGGER prune_observations AFTER INSERT ON observation_stream_entries
    FOR EACH ROW WHEN (current_user = 'codename_worker' AND NEW.position % 32 = 0) EXECUTE FUNCTION prune_observation_stream_entries();

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;
DROP TRIGGER observe_operation_phase ON operations;
DROP TRIGGER observe_inserted_log ON logs;
DROP TABLE observation_stream_entries;
DROP FUNCTION append_operation_stream_entry();
DROP FUNCTION append_log_stream_entry();
DROP FUNCTION prune_observation_stream_entries();
