-- +goose Up
SET LOCAL search_path = codename, pg_catalog;
ALTER TABLE provider_accounts
    ADD COLUMN requested_zone_refs text[] CHECK (cardinality(requested_zone_refs) <= 64),
    ADD COLUMN requested_tags text[] CHECK (requested_tags <@ ARRAY['tag:codename-server', 'tag:codename-cp', 'tag:codename-ci']::text[]);

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;
ALTER TABLE provider_accounts DROP COLUMN requested_tags, DROP COLUMN requested_zone_refs;
