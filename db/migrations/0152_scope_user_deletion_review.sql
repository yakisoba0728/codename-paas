-- +goose Up
SET LOCAL search_path = codename, pg_catalog;

ALTER POLICY owner_user_delete_review ON users USING (
    current_setting('app.user_delete_review', true) = 'on'
    AND installation_id = codename.local_installation()
    AND EXISTS (
        SELECT FROM installation_owners own
        JOIN memberships target ON target.org_id = own.org_id
        JOIN memberships actor ON actor.org_id = own.org_id
        WHERE own.installation_id = users.installation_id AND own.org_id = codename.tenant_org()
            AND target.user_id = users.id
            AND actor.user_id = codename.tenant_subject() AND actor.role = 'admin' AND actor.revoked_at IS NULL
    )
);

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;

ALTER POLICY owner_user_delete_review ON users USING (
    installation_id = codename.local_installation() AND EXISTS (
        SELECT FROM installation_owners own JOIN memberships m ON own.org_id = m.org_id
        WHERE own.installation_id = users.installation_id AND own.org_id = codename.tenant_org()
            AND m.user_id = users.id
    )
);
