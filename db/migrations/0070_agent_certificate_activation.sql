-- +goose Up
SET LOCAL search_path = codename, pg_catalog;

ALTER TABLE agent_certificates
    ADD COLUMN activated_at timestamptz,
    ADD COLUMN overlap_until timestamptz;

ALTER TABLE agent_certificates NO FORCE ROW LEVEL SECURITY;
UPDATE agent_certificates SET activated_at = issued_at;
ALTER TABLE agent_certificates FORCE ROW LEVEL SECURITY;

ALTER TABLE agent_certificates
    ALTER COLUMN activated_at SET DEFAULT now(),
    ADD CONSTRAINT agent_certificate_activation_order
        CHECK (activated_at IS NULL OR activated_at >= issued_at),
    ADD CONSTRAINT agent_certificate_overlap_order
        CHECK (overlap_until IS NULL OR
            (activated_at IS NOT NULL AND overlap_until >= activated_at AND overlap_until <= expires_at));

GRANT UPDATE (activated_at, overlap_until) ON agent_certificates TO codename_signer;

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;

REVOKE UPDATE (activated_at, overlap_until) ON agent_certificates FROM codename_signer;
ALTER TABLE agent_certificates DROP COLUMN overlap_until, DROP COLUMN activated_at;
