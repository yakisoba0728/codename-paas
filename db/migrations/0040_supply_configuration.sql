-- +goose Up
SET LOCAL search_path = codename, pg_catalog;
ALTER TABLE build_pools ADD COLUMN created_at timestamptz NOT NULL DEFAULT 'epoch',
                       ADD COLUMN updated_at timestamptz NOT NULL DEFAULT 'epoch';
ALTER TABLE build_pools ALTER COLUMN created_at SET DEFAULT now(), ALTER COLUMN updated_at SET DEFAULT now();
ALTER TABLE services ADD COLUMN secret_bindings jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(secret_bindings) = 'object');
GRANT DELETE ON build_pool_members TO codename_api;

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;
REVOKE DELETE ON build_pool_members FROM codename_api;
ALTER TABLE services DROP COLUMN secret_bindings;
ALTER TABLE build_pools DROP COLUMN created_at, DROP COLUMN updated_at;
