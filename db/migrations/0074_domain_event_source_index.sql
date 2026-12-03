-- +goose NO TRANSACTION
-- +goose Up
-- 보류, 재시도, 예약, 롤아웃 기록은 출처로 찾는다. 출처가 없거나 오래된 경우에도 환경 이력 전체를 훑지 않게 한다.
-- 쓰기를 막지 않도록 CONCURRENTLY로 만든다. 실패한 동시 생성은 같은 이름의 INVALID 인덱스를 남기므로,
-- 다시 실행하면 그 인덱스를 다른 이름으로 옮겨 CONCURRENTLY로 지운 뒤 새로 만든다. 유효한 인덱스는 그대로 둔다.
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_catalog.pg_index
               WHERE indexrelid = pg_catalog.to_regclass('codename.domain_events_source') AND NOT indisvalid) THEN
        ALTER INDEX codename.domain_events_source RENAME TO domain_events_source_invalid;
    END IF;
END
$$;
-- +goose StatementEnd
DROP INDEX CONCURRENTLY IF EXISTS codename.domain_events_source_invalid;
CREATE INDEX CONCURRENTLY IF NOT EXISTS domain_events_source ON codename.domain_events (org_id, source, occurred_at DESC, id DESC);

-- +goose Down
DROP INDEX CONCURRENTLY IF EXISTS codename.domain_events_source;
