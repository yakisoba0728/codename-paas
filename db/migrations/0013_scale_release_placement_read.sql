-- +goose Up
SET LOCAL search_path = codename, pg_catalog;
GRANT SELECT (org_id, release_id, placement_id) ON release_placements TO codename_worker;

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;
REVOKE SELECT (org_id, release_id, placement_id) ON release_placements FROM codename_worker;
