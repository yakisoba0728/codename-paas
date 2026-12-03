-- +goose Up
SET search_path = codename, pg_catalog;

CREATE TABLE authentication_summary_runs (
    installation_id uuid PRIMARY KEY REFERENCES installations (id) ON DELETE CASCADE,
    run_id uuid NOT NULL,
    started_at timestamptz NOT NULL
);
ALTER TABLE authentication_summary_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE authentication_summary_runs FORCE ROW LEVEL SECURITY;
CREATE POLICY authentication_summary_installation ON authentication_summary_runs TO codename_api
    USING (installation_id = codename.local_installation())
    WITH CHECK (installation_id = codename.local_installation());
GRANT SELECT, INSERT, DELETE ON authentication_summary_runs TO codename_api;

-- +goose Down
DROP TABLE codename.authentication_summary_runs;
