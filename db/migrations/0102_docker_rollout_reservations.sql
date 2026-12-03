-- +goose Up
SET LOCAL search_path = codename, pg_catalog;

ALTER TABLE agent_progress_checkpoints
    ADD COLUMN docker_workload_capable boolean NOT NULL DEFAULT false,
    ADD COLUMN docker_workload_lease_until timestamptz;

CREATE TABLE approved_docker_placement_members (
    org_id uuid NOT NULL,
    operation_id uuid NOT NULL,
    placement_id uuid NOT NULL,
    group_generation generation_no NOT NULL,
    target_id uuid NOT NULL,
    target_generation generation_no NOT NULL,
    agent_id uuid NOT NULL,
    enrollment_generation generation_no NOT NULL,
    PRIMARY KEY (org_id, operation_id, placement_id, target_id, agent_id),
    FOREIGN KEY (org_id, operation_id) REFERENCES operations (org_id, id) ON DELETE CASCADE
);
ALTER TABLE approved_docker_placement_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE approved_docker_placement_members FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON approved_docker_placement_members TO codename_api, codename_signer, codename_worker
    USING (org_id = tenant_org()) WITH CHECK (org_id = tenant_org());
GRANT INSERT ON approved_docker_placement_members TO codename_api;
GRANT SELECT ON approved_docker_placement_members TO codename_signer, codename_worker, codename_backup;

-- +goose Down
DROP TABLE codename.approved_docker_placement_members;
ALTER TABLE codename.agent_progress_checkpoints
    DROP COLUMN docker_workload_lease_until,
    DROP COLUMN docker_workload_capable;
