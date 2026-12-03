-- +goose Up
SET LOCAL search_path = codename, pg_catalog;

CREATE TABLE spec_route_work (
    org_id uuid NOT NULL,
    operation_id uuid NOT NULL,
    step_no integer NOT NULL CHECK (step_no BETWEEN 1 AND 50),
    route_id uuid NOT NULL,
    route_generation generation_no NOT NULL,
    desired jsonb NOT NULL CHECK (jsonb_typeof(desired)='object'),
    PRIMARY KEY (org_id,operation_id,step_no),
    UNIQUE (org_id,operation_id,route_id),
    FOREIGN KEY (org_id,operation_id) REFERENCES operations (org_id,id)
);
ALTER TABLE spec_route_work ENABLE ROW LEVEL SECURITY;
ALTER TABLE spec_route_work FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON spec_route_work TO codename_api,codename_worker
    USING (org_id=codename.tenant_org()) WITH CHECK (org_id=codename.tenant_org());
GRANT SELECT, INSERT ON spec_route_work TO codename_api;
GRANT SELECT ON spec_route_work TO codename_worker,codename_backup;

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;
DROP TABLE spec_route_work;
