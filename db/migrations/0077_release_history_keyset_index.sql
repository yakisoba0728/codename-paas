-- +goose NO TRANSACTION
-- +goose Up
-- 릴리스 이력과 직전 정상 릴리스 조회는 (created_at DESC, id DESC)로 끊는다. releases_history(id 오름차순)를 대신할 인덱스를 먼저 유효하게 만든다.
-- 정리 블록과 마지막 검사의 이유는 audit_operation_index 이관에 적었다.
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_catalog.pg_index
               WHERE indexrelid = pg_catalog.to_regclass('codename.releases_history_keyset') AND NOT indisvalid) THEN
        LOCK TABLE codename.releases IN SHARE UPDATE EXCLUSIVE MODE NOWAIT;
        ALTER INDEX codename.releases_history_keyset RENAME TO releases_history_keyset_invalid;
    END IF;
EXCEPTION WHEN lock_not_available THEN
    RAISE EXCEPTION 'could not replace invalid index releases_history_keyset: another goose run building it, VACUUM, ANALYZE or autovacuum holds codename.releases; the version was not recorded, run goose again after that ends'
        USING ERRCODE = 'lock_not_available';
END
$$;
-- +goose StatementEnd
DROP INDEX CONCURRENTLY IF EXISTS codename.releases_history_keyset_invalid;
CREATE INDEX CONCURRENTLY IF NOT EXISTS releases_history_keyset ON codename.releases (org_id, application_id, created_at DESC, id DESC);
-- +goose StatementBegin
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_index
                   WHERE indexrelid = pg_catalog.to_regclass('codename.releases_history_keyset') AND indisvalid) THEN
        RAISE EXCEPTION 'index codename.releases_history_keyset is not valid; the version was not recorded, run goose again after other goose runs end'
            USING ERRCODE = 'object_not_in_prerequisite_state';
    END IF;
END
$$;
-- +goose StatementEnd

-- +goose Down
DROP INDEX CONCURRENTLY IF EXISTS codename.releases_history_keyset;
