-- +goose NO TRANSACTION
-- +goose Up
-- 리비전 이력 페이지는 (created_at DESC, id DESC)로 끊는다. 범위 열을 모두 앞에 두어 정렬 없이 앞쪽만 읽는다.
-- 쓰기를 막지 않도록 CONCURRENTLY로 만든다. 실패한 동시 생성은 같은 이름의 INVALID 인덱스를 남기므로,
-- 다시 실행하면 그 인덱스를 다른 이름으로 옮겨 CONCURRENTLY로 지운 뒤 새로 만든다. 유효한 인덱스는 그대로 둔다.
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_catalog.pg_index
               WHERE indexrelid = pg_catalog.to_regclass('codename.revisions_history') AND NOT indisvalid) THEN
        ALTER INDEX codename.revisions_history RENAME TO revisions_history_invalid;
    END IF;
END
$$;
-- +goose StatementEnd
DROP INDEX CONCURRENTLY IF EXISTS codename.revisions_history_invalid;
CREATE INDEX CONCURRENTLY IF NOT EXISTS revisions_history ON codename.revisions (org_id, project_id, environment_id, application_id, created_at DESC, id DESC);

-- +goose Down
DROP INDEX CONCURRENTLY IF EXISTS codename.revisions_history;
