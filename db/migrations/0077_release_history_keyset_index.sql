-- +goose NO TRANSACTION
-- +goose Up
-- 릴리스 이력과 직전 정상 릴리스 조회는 (created_at DESC, id DESC)로 끊는다. releases_history(id 오름차순)를 대신할 인덱스를 먼저 유효하게 만든다.
-- 쓰기를 막지 않도록 CONCURRENTLY로 만든다. 실패한 동시 생성은 같은 이름의 INVALID 인덱스를 남기므로,
-- 다시 실행하면 그 인덱스를 다른 이름으로 옮겨 CONCURRENTLY로 지운 뒤 새로 만든다. 유효한 인덱스는 그대로 둔다.
-- goose는 실행끼리 잠그지 않으므로 그 INVALID 인덱스는 겹친 다른 실행이 아직 만들고 있는 것일 수 있다. 동시 생성은 끝날 때까지
-- 표에 SHARE UPDATE EXCLUSIVE를 쥐므로, 이름을 옮기기 전에 같은 잠금을 NOWAIT로 잡아 그런 생성이 있으면 바로 실패한다.
-- 기다리는 문장의 스냅숏은 그 생성이 기다리는 대상이 되어 서로 기다리게 된다. 앞선 실행이 끝난 뒤 goose를 다시 실행한다.
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_catalog.pg_index
               WHERE indexrelid = pg_catalog.to_regclass('codename.releases_history_keyset') AND NOT indisvalid) THEN
        LOCK TABLE codename.releases IN SHARE UPDATE EXCLUSIVE MODE NOWAIT;
        ALTER INDEX codename.releases_history_keyset RENAME TO releases_history_keyset_invalid;
    END IF;
END
$$;
-- +goose StatementEnd
DROP INDEX CONCURRENTLY IF EXISTS codename.releases_history_keyset_invalid;
CREATE INDEX CONCURRENTLY IF NOT EXISTS releases_history_keyset ON codename.releases (org_id, application_id, created_at DESC, id DESC);

-- +goose Down
DROP INDEX CONCURRENTLY IF EXISTS codename.releases_history_keyset;
