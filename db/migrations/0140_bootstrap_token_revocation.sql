-- +goose Up
-- +goose StatementBegin
CREATE FUNCTION codename.keep_bootstrap_token_revocation() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at THEN
        RAISE EXCEPTION 'bootstrap token revocation cannot change' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION codename.keep_bootstrap_token_revocation() FROM PUBLIC;

CREATE TRIGGER bootstrap_token_revocation_write_once
    BEFORE UPDATE OF revoked_at ON codename.bootstrap_tokens
    FOR EACH ROW EXECUTE FUNCTION codename.keep_bootstrap_token_revocation();

-- +goose Down
DROP TRIGGER bootstrap_token_revocation_write_once ON codename.bootstrap_tokens;
DROP FUNCTION codename.keep_bootstrap_token_revocation();
