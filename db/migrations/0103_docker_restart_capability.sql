-- +goose Up
GRANT SELECT (org_id, agent_id, enrollment_generation, trust_generation, docker_workload_capable, docker_workload_lease_until)
    ON codename.agent_progress_checkpoints TO codename_api;

-- +goose Down
REVOKE SELECT (org_id, agent_id, enrollment_generation, trust_generation, docker_workload_capable, docker_workload_lease_until)
    ON codename.agent_progress_checkpoints FROM codename_api;
