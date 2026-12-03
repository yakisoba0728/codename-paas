-- +goose Up
SET LOCAL search_path = codename, pg_catalog;
ALTER TABLE routes ADD COLUMN name dns_label,
    ADD COLUMN created_at timestamptz NOT NULL DEFAULT now(),
    ADD COLUMN updated_at timestamptz NOT NULL DEFAULT now(),
    ADD UNIQUE (org_id, project_id, environment_id, name);
ALTER TABLE tunnels ADD COLUMN name dns_label,
    ADD COLUMN created_at timestamptz NOT NULL DEFAULT now(),
    ADD COLUMN updated_at timestamptz NOT NULL DEFAULT now();
ALTER TABLE provider_accounts
    ADD COLUMN created_at timestamptz NOT NULL DEFAULT now(),
    ADD COLUMN updated_at timestamptz NOT NULL DEFAULT now();
ALTER TABLE notification_channels ADD COLUMN created_at timestamptz NOT NULL DEFAULT now();

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;
ALTER TABLE notification_channels DROP COLUMN created_at;
ALTER TABLE provider_accounts DROP COLUMN updated_at, DROP COLUMN created_at;
ALTER TABLE tunnels DROP COLUMN updated_at, DROP COLUMN created_at, DROP COLUMN name;
ALTER TABLE routes DROP COLUMN updated_at, DROP COLUMN created_at, DROP COLUMN name;
