-- +goose Up
SET search_path = codename, pg_catalog;

CREATE INDEX audit_events_request ON audit_events (org_id, request_id);

-- +goose Down
SET search_path = codename, pg_catalog;

DROP INDEX audit_events_request;
