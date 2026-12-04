-- +goose Up
SET LOCAL search_path = codename, pg_catalog;

CREATE TABLE deferred_github_triggers (
    org_id uuid NOT NULL,
    application_id uuid NOT NULL,
    source_id uuid NOT NULL,
    source_ref text NOT NULL CHECK (length(source_ref) BETWEEN 1 AND 255),
    transition_no generation_no NOT NULL,
    observation_id uuid NOT NULL,
    blocking_operation_id uuid NOT NULL,
    deferred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (org_id, application_id),
    FOREIGN KEY (org_id, application_id) REFERENCES applications (org_id, id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, source_id, source_ref, transition_no)
        REFERENCES trigger_observations (org_id, source_id, source_ref, transition_no) ON DELETE CASCADE,
    FOREIGN KEY (org_id, observation_id) REFERENCES trigger_observations (org_id, id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, blocking_operation_id) REFERENCES operations (org_id, id)
);
CREATE INDEX deferred_github_triggers_source ON deferred_github_triggers (org_id, source_id, source_ref);
ALTER TABLE deferred_github_triggers ENABLE ROW LEVEL SECURITY;
ALTER TABLE deferred_github_triggers FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON deferred_github_triggers TO codename_api
    USING (org_id = tenant_org()) WITH CHECK (org_id = tenant_org());
GRANT SELECT, INSERT, UPDATE, DELETE ON deferred_github_triggers TO codename_api;
GRANT SELECT ON deferred_github_triggers TO codename_backup;

-- +goose Down
DROP TABLE codename.deferred_github_triggers;
