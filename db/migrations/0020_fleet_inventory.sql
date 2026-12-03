-- +goose Up
SET LOCAL search_path TO codename, pg_catalog;

GRANT SELECT (org_id, target_id, id, cpu_millicores, memory_bytes)
    ON runtime_reservations TO codename_api;

GRANT DELETE ON placement_group_targets TO codename_api;

ALTER TABLE servers ADD COLUMN provider_account_id uuid,
    ADD COLUMN open_tailnet_accepted boolean NOT NULL DEFAULT false,
    ADD FOREIGN KEY (org_id, provider_account_id) REFERENCES provider_accounts (org_id, id),
    ADD CHECK (network_provider = 'tailscale' OR (provider_account_id IS NULL AND NOT open_tailnet_accepted));

ALTER TABLE servers ADD COLUMN created_at timestamptz;
ALTER TABLE servers ALTER COLUMN created_at SET DEFAULT now();
ALTER TABLE clusters ADD COLUMN created_at timestamptz;
ALTER TABLE clusters ALTER COLUMN created_at SET DEFAULT now();
ALTER TABLE targets ADD COLUMN created_at timestamptz;
ALTER TABLE targets ALTER COLUMN created_at SET DEFAULT now();
ALTER TABLE placement_groups ADD COLUMN created_at timestamptz;
ALTER TABLE placement_groups ALTER COLUMN created_at SET DEFAULT now();
ALTER TABLE assignments ADD COLUMN created_at timestamptz;
ALTER TABLE assignments ALTER COLUMN created_at SET DEFAULT now();

ALTER TABLE servers ADD COLUMN updated_at timestamptz;
ALTER TABLE clusters ADD COLUMN updated_at timestamptz;
ALTER TABLE targets ADD COLUMN updated_at timestamptz;
ALTER TABLE placement_groups ADD COLUMN updated_at timestamptz;

-- +goose Down
SET LOCAL search_path TO codename, pg_catalog;

REVOKE SELECT (org_id, target_id, id, cpu_millicores, memory_bytes)
    ON runtime_reservations FROM codename_api;

REVOKE DELETE ON placement_group_targets FROM codename_api;
ALTER TABLE servers DROP COLUMN provider_account_id, DROP COLUMN open_tailnet_accepted;
ALTER TABLE assignments DROP COLUMN created_at;
ALTER TABLE placement_groups DROP COLUMN created_at, DROP COLUMN updated_at;
ALTER TABLE targets DROP COLUMN created_at, DROP COLUMN updated_at;
ALTER TABLE clusters DROP COLUMN created_at, DROP COLUMN updated_at;
ALTER TABLE servers DROP COLUMN created_at, DROP COLUMN updated_at;
