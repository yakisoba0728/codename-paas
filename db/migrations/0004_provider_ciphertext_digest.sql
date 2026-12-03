-- +goose Up
SET LOCAL search_path = codename, pg_catalog;
ALTER TABLE secret_versions ADD COLUMN provider_ciphertext_digest sha256_digest
    CHECK (provider_ciphertext_digest IS NULL OR purpose IN ('connector', 'tailnet-join'));

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;
ALTER TABLE secret_versions DROP COLUMN provider_ciphertext_digest;
