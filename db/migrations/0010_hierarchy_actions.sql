-- +goose Up
SET LOCAL search_path = codename, pg_catalog;

ALTER TABLE decision_replays ADD COLUMN result_generation generation_no;

-- +goose StatementBegin
CREATE FUNCTION settle_unstarted_cancellation() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, codename AS $fn$
BEGIN
    -- The operation row also serializes worker lease acquisition.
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

REVOKE EXECUTE ON FUNCTION settle_unstarted_cancellation() FROM PUBLIC;

CREATE TRIGGER settle_unstarted_cancellation BEFORE UPDATE OF cancel_requested_at ON operations
    FOR EACH ROW EXECUTE FUNCTION settle_unstarted_cancellation();

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;
DROP TRIGGER settle_unstarted_cancellation ON operations;
DROP FUNCTION settle_unstarted_cancellation();
ALTER TABLE decision_replays DROP COLUMN result_generation;
