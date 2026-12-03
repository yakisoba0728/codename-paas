-- +goose NO TRANSACTION
-- +goose Up
-- 리비전 이력 페이지는 (created_at DESC, id DESC)로 끊는다. 범위 열을 모두 앞에 두어 정렬 없이 앞쪽만 읽는다.
-- 정리 블록과 마지막 검사의 이유는 audit_operation_index 이관에 적었다.
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_catalog.pg_index
               WHERE indexrelid = pg_catalog.to_regclass('codename.revisions_history') AND NOT indisvalid) THEN
        LOCK TABLE codename.revisions IN SHARE UPDATE EXCLUSIVE MODE NOWAIT;
        ALTER INDEX codename.revisions_history RENAME TO revisions_history_invalid;
    END IF;
EXCEPTION WHEN lock_not_available THEN
    RAISE EXCEPTION 'could not replace invalid index revisions_history: another goose run building it, VACUUM, ANALYZE or autovacuum holds codename.revisions; the version was not recorded, run goose again after that ends'
        USING ERRCODE = 'lock_not_available';
END
$$;
-- +goose StatementEnd
DROP INDEX CONCURRENTLY IF EXISTS codename.revisions_history_invalid;
CREATE INDEX CONCURRENTLY IF NOT EXISTS revisions_history ON codename.revisions (org_id, project_id, environment_id, application_id, created_at DESC, id DESC);
-- +goose StatementBegin
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_index
                   WHERE indexrelid = pg_catalog.to_regclass('codename.revisions_history') AND indisvalid) THEN
        RAISE EXCEPTION 'index codename.revisions_history is not valid; the version was not recorded, run goose again after other goose runs end'
            USING ERRCODE = 'object_not_in_prerequisite_state';
    END IF;
END
$$;
-- +goose StatementEnd

-- +goose Down
DROP INDEX CONCURRENTLY IF EXISTS codename.revisions_history;
