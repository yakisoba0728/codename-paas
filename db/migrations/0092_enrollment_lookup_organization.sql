-- +goose Up
SET LOCAL search_path = codename, pg_catalog;

ALTER POLICY enrollment_id_lookup ON enrollment_token_index
    USING (org_id::text = current_setting('app.org_id', true)
        AND enrollment_id::text = current_setting('app.lookup_enrollment', true));

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;

ALTER POLICY enrollment_id_lookup ON enrollment_token_index
    USING (enrollment_id::text = current_setting('app.lookup_enrollment', true));
