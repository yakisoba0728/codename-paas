-- +goose Up
SET LOCAL search_path = codename, pg_catalog;

CREATE TABLE storage_key_history (
    installation_id uuid NOT NULL REFERENCES installations(id) ON DELETE CASCADE,
    purpose text NOT NULL CHECK (purpose IN (
        'runtime', 'build', 'registry-pull', 'registry-push', 'source-key', 'webhook',
        'notification', 'backup', 'provider-cloudflare', 'provider-tailscale', 'connector', 'tailnet-join'
    )),
    key_id text NOT NULL CHECK (key_id ~ '^[0-9a-f]{64}$'),
    retired boolean NOT NULL,
    compromised boolean NOT NULL CHECK (NOT compromised OR retired),
    PRIMARY KEY (installation_id, purpose, key_id, retired, compromised)
);

ALTER TABLE storage_key_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE storage_key_history FORCE ROW LEVEL SECURITY;
CREATE POLICY installation_scope ON storage_key_history TO codename_worker
    USING (installation_id::text = current_setting('app.installation_id', true))
    WITH CHECK (installation_id::text = current_setting('app.installation_id', true));

GRANT SELECT, INSERT ON storage_key_history TO codename_worker;
GRANT SELECT ON storage_key_history TO codename_backup;

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;
DROP TABLE storage_key_history;
