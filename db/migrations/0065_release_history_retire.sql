-- +goose NO TRANSACTION
-- +goose Up
-- 대체 인덱스 releases_history_keyset이 유효할 때만 기존 releases_history를 CONCURRENTLY로 지운다.
-- +goose StatementBegin
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_index
                   WHERE indexrelid = pg_catalog.to_regclass('codename.releases_history_keyset')
                       AND indisvalid AND indisready) THEN
        RAISE EXCEPTION 'releases_history_keyset must be valid before releases_history is dropped';
    END IF;
END
$$;
-- +goose StatementEnd
DROP INDEX CONCURRENTLY IF EXISTS codename.releases_history;

-- +goose Down
-- 기존 인덱스를 먼저 유효하게 되살린다. 대체 인덱스는 releases_history_keyset 이관의 Down이 지운다.
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_catalog.pg_index
               WHERE indexrelid = pg_catalog.to_regclass('codename.releases_history') AND NOT indisvalid) THEN
        ALTER INDEX codename.releases_history RENAME TO releases_history_invalid;
    END IF;
END
$$;
-- +goose StatementEnd
DROP INDEX CONCURRENTLY IF EXISTS codename.releases_history_invalid;
CREATE INDEX CONCURRENTLY IF NOT EXISTS releases_history ON codename.releases (org_id, application_id, created_at DESC, id);
