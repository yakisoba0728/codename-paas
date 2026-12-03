-- +goose Up
SET LOCAL search_path = codename, pg_catalog;
ALTER TABLE agent_progress_checkpoints ADD COLUMN restart_capable boolean NOT NULL DEFAULT false;
GRANT SELECT (restart_capable) ON codename.agent_progress_checkpoints TO codename_api;

-- +goose Down
ALTER TABLE codename.agent_progress_checkpoints DROP COLUMN restart_capable;
