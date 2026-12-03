-- +goose Up
SET LOCAL search_path = codename, pg_catalog;

ALTER TABLE agent_progress_checkpoints
    ADD COLUMN observation_heartbeat_sequence bigint NOT NULL DEFAULT 0 CHECK (observation_heartbeat_sequence >= 0);

CREATE TABLE agent_observation_watermarks (
    org_id uuid NOT NULL,
    agent_id uuid NOT NULL,
    resource_id uuid NOT NULL,
    session_id uuid NOT NULL,
    observation_sequence bigint NOT NULL CHECK (observation_sequence > 0),
    heartbeat_sequence bigint NOT NULL CHECK (heartbeat_sequence > observation_sequence),
    validated_at timestamptz NOT NULL,
    PRIMARY KEY (org_id, agent_id, resource_id),
    FOREIGN KEY (org_id, agent_id) REFERENCES agents (org_id, id)
);

ALTER TABLE agent_observation_watermarks ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent_observation_watermarks FORCE ROW LEVEL SECURITY;
CREATE POLICY agent_observation_watermarks_org ON agent_observation_watermarks TO codename_signer
    USING (org_id = tenant_org()) WITH CHECK (org_id = tenant_org());
GRANT SELECT, INSERT, UPDATE, DELETE ON agent_observation_watermarks TO codename_signer;

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;

DROP TABLE agent_observation_watermarks;
ALTER TABLE agent_progress_checkpoints DROP COLUMN observation_heartbeat_sequence;
