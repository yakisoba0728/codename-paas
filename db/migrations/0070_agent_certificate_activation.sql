-- +goose Up
ALTER TABLE codename.agent_certificates
    ADD COLUMN activated_at timestamptz,
    ADD COLUMN overlap_until timestamptz;

ALTER TABLE codename.agent_certificates NO FORCE ROW LEVEL SECURITY;
UPDATE codename.agent_certificates SET activated_at = issued_at;
ALTER TABLE codename.agent_certificates FORCE ROW LEVEL SECURITY;

ALTER TABLE codename.agent_certificates
    ALTER COLUMN activated_at SET DEFAULT now(),
    ADD CONSTRAINT agent_certificate_activation_order
        CHECK (activated_at IS NULL OR activated_at >= issued_at),
    ADD CONSTRAINT agent_certificate_overlap_order
        CHECK (overlap_until IS NULL OR
            (activated_at IS NOT NULL AND overlap_until >= activated_at AND overlap_until <= expires_at));

GRANT UPDATE (activated_at, overlap_until) ON codename.agent_certificates TO codename_signer;

-- +goose Down
REVOKE UPDATE (activated_at, overlap_until) ON codename.agent_certificates FROM codename_signer;
ALTER TABLE codename.agent_certificates DROP COLUMN overlap_until, DROP COLUMN activated_at;
