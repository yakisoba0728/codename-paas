-- +goose Up
SET LOCAL search_path = codename, pg_catalog;

CREATE TABLE kubernetes_node_inventory (
    org_id uuid NOT NULL,
    target_id uuid NOT NULL,
    agent_id uuid NOT NULL,
    enrollment_generation generation_no NOT NULL,
    trust_generation generation_no NOT NULL,
    certificate_serial bytea NOT NULL,
    generation generation_no NOT NULL,
    observed_at timestamptz NOT NULL,
    nodes jsonb NOT NULL CHECK (jsonb_typeof(nodes) = 'array' AND jsonb_array_length(nodes) <= 500),
    signed_report bytea NOT NULL CHECK (octet_length(signed_report) BETWEEN 1 AND 262143),
    PRIMARY KEY (org_id, target_id),
    FOREIGN KEY (org_id, agent_id, target_id) REFERENCES agents (org_id, id, target_id),
    FOREIGN KEY (org_id, agent_id, certificate_serial) REFERENCES agent_certificates (org_id, agent_id, serial)
);
ALTER TABLE kubernetes_node_inventory ENABLE ROW LEVEL SECURITY;
ALTER TABLE kubernetes_node_inventory FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON kubernetes_node_inventory TO codename_api, codename_worker, codename_signer, codename_recovery
    USING (org_id = codename.tenant_org()) WITH CHECK (org_id = codename.tenant_org());
GRANT SELECT ON kubernetes_node_inventory TO codename_api, codename_signer, codename_backup;
GRANT SELECT, INSERT, UPDATE ON kubernetes_node_inventory TO codename_worker;

-- Include clusters connected before inventory reporting was introduced.
CREATE POLICY inventory_migration_org ON organizations FOR SELECT TO codename_migrator USING (true);
CREATE POLICY inventory_migration_cluster ON clusters FOR SELECT TO codename_migrator USING (true);
CREATE POLICY inventory_migration_dispatch ON dispatch_organizations FOR INSERT TO codename_migrator WITH CHECK (true);
CREATE POLICY inventory_migration_dispatch_read ON dispatch_organizations FOR SELECT TO codename_migrator USING (true);
INSERT INTO dispatch_organizations (org_id, installation_id, next_check_at)
SELECT o.id, o.installation_id, clock_timestamp()
FROM organizations o
WHERE EXISTS (SELECT FROM clusters c WHERE c.org_id = o.id)
ON CONFLICT (org_id) DO NOTHING;
DROP POLICY inventory_migration_dispatch_read ON dispatch_organizations;
DROP POLICY inventory_migration_dispatch ON dispatch_organizations;
DROP POLICY inventory_migration_cluster ON clusters;
DROP POLICY inventory_migration_org ON organizations;

-- +goose Down
DROP TABLE codename.kubernetes_node_inventory;
