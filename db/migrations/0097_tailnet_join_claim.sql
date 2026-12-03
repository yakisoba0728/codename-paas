-- +goose Up
SET LOCAL search_path = codename, pg_catalog;
-- 0066_tailnet_claim already creates tailnet_join_admissions. The claim
-- authority additionally binds the material to the server's provider account.
GRANT SELECT (account_id) ON tailnet_join_material TO codename_api;

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;
REVOKE SELECT (account_id) ON tailnet_join_material FROM codename_api;
