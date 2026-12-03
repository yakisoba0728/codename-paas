-- +goose NO TRANSACTION
-- +goose Up
-- 릴리스 이력과 직전 정상 릴리스 조회는 (created_at DESC, id DESC)로 끊는다. releases_history(id 오름차순)를 대신할 인덱스를 먼저 유효하게 만든다.
-- 쓰기를 막지 않도록 CONCURRENTLY로 만든다. 실패한 동시 생성은 같은 이름의 INVALID 인덱스를 남기므로,
-- 다시 실행하면 그 인덱스를 다른 이름으로 옮겨 CONCURRENTLY로 지운 뒤 새로 만든다. 유효한 인덱스는 그대로 둔다.
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_catalog.pg_index
               WHERE indexrelid = pg_catalog.to_regclass('codename.releases_history_keyset') AND NOT indisvalid) THEN
        ALTER INDEX codename.releases_history_keyset RENAME TO releases_history_keyset_invalid;
    END IF;
END
$$;
-- +goose StatementEnd
DROP INDEX CONCURRENTLY IF EXISTS codename.releases_history_keyset_invalid;
CREATE INDEX CONCURRENTLY IF NOT EXISTS releases_history_keyset ON codename.releases (org_id, application_id, created_at DESC, id DESC);

-- +goose Down
DROP INDEX CONCURRENTLY IF EXISTS codename.releases_history_keyset;
