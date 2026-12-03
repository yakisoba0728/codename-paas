-- +goose Up
SET LOCAL search_path = codename, pg_catalog;

CREATE TABLE approved_docker_route_shifts (
    org_id uuid NOT NULL,
    operation_id uuid NOT NULL,
    placement_id uuid NOT NULL,
    route_id uuid NOT NULL,
    route_generation generation_no NOT NULL,
    PRIMARY KEY (org_id, operation_id, placement_id),
    UNIQUE (org_id, route_id, route_generation),
    FOREIGN KEY (org_id, operation_id) REFERENCES operations (org_id, id) ON DELETE CASCADE
);
ALTER TABLE approved_docker_route_shifts ENABLE ROW LEVEL SECURITY;
ALTER TABLE approved_docker_route_shifts FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON approved_docker_route_shifts TO codename_api, codename_signer, codename_worker
    USING (org_id = tenant_org()) WITH CHECK (org_id = tenant_org());
GRANT INSERT ON approved_docker_route_shifts TO codename_api;
GRANT SELECT ON approved_docker_route_shifts TO codename_signer, codename_worker, codename_backup;

GRANT SELECT (isolation_degraded, private_address) ON servers TO codename_signer;

-- +goose Down
REVOKE SELECT (isolation_degraded, private_address) ON codename.servers FROM codename_signer;
DROP TABLE codename.approved_docker_route_shifts;
