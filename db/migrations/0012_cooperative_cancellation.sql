-- +goose Up
SET LOCAL search_path = codename, pg_catalog;

ALTER TABLE operations ADD COLUMN cancellation_reason text CHECK (cancellation_reason = 'ai-disabled');

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION settle_unstarted_cancellation() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, codename AS $fn$
BEGIN
    IF OLD.cancel_requested_at IS NOT NULL OR NEW.cancel_requested_at IS NULL OR OLD.finished_at IS NOT NULL THEN
        RETURN NEW;
    END IF;
    IF EXISTS (SELECT FROM api_tokens t JOIN organizations o ON o.id = t.org_id
               WHERE t.org_id = OLD.org_id AND t.id = OLD.actor_id
               AND t.kind = 'ai' AND o.ai_write_disabled AND OLD.authority = 'managed') THEN
        NEW.cancellation_reason := 'ai-disabled';
    END IF;
    IF OLD.phase = 'Queued'
       AND NOT EXISTS (SELECT FROM operation_steps s WHERE s.org_id = OLD.org_id
                       AND s.operation_id = OLD.id AND s.attempt > 0)
       AND NOT EXISTS (SELECT FROM release_command_runs c WHERE c.org_id = OLD.org_id AND c.operation_id = OLD.id)
       AND NOT EXISTS (SELECT FROM release_target_states t WHERE t.org_id = OLD.org_id AND t.release_id = OLD.release_id) THEN
        NEW.phase := 'Cancelled';
        NEW.reason := NEW.cancellation_reason;
        NEW.finished_at := NEW.cancel_requested_at;
    ELSIF OLD.phase <> 'Held' THEN
        NEW.phase := 'Cancelling';
        NEW.reason := NULL;
    END IF;
    RETURN NEW;
END;
$fn$;
-- +goose StatementEnd

CREATE INDEX operations_cancelling ON operations (org_id, cancel_requested_at, id) WHERE phase = 'Cancelling';

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;

DROP INDEX operations_cancelling;
ALTER TABLE operations DROP COLUMN cancellation_reason;

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION settle_unstarted_cancellation() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, codename AS $fn$
BEGIN
    IF OLD.phase = 'Queued' AND OLD.cancel_requested_at IS NULL AND NEW.cancel_requested_at IS NOT NULL
       AND NOT EXISTS (SELECT FROM operation_steps s WHERE s.org_id = OLD.org_id
                       AND s.operation_id = OLD.id AND s.attempt > 0) THEN
        NEW.phase := 'Cancelled';
        NEW.finished_at := NEW.cancel_requested_at;
        IF EXISTS (SELECT FROM api_tokens t JOIN organizations o ON o.id = t.org_id
                   WHERE t.org_id = OLD.org_id AND t.id = OLD.actor_id
                   AND t.kind = 'ai' AND o.ai_write_disabled AND OLD.authority = 'managed') THEN
            NEW.reason := 'ai-disabled';
        END IF;
    END IF;
    RETURN NEW;
END;
$fn$;
-- +goose StatementEnd
