-- +goose Up
GRANT SELECT (sanitized_diff) ON codename.change_plans TO codename_signer;

-- +goose Down
REVOKE SELECT (sanitized_diff) ON codename.change_plans FROM codename_signer;
