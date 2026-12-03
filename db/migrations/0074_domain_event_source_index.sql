-- +goose NO TRANSACTION
-- +goose Up
-- 보류, 재시도, 예약, 롤아웃 기록은 출처로 찾는다. 출처가 없거나 오래된 경우에도 환경 이력 전체를 훑지 않게 한다.
-- 정리 블록과 마지막 검사의 이유는 audit_operation_index 이관에 적었다.
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_catalog.pg_index
               WHERE indexrelid = pg_catalog.to_regclass('codename.domain_events_source') AND NOT indisvalid) THEN
        LOCK TABLE codename.domain_events IN SHARE UPDATE EXCLUSIVE MODE NOWAIT;
        ALTER INDEX codename.domain_events_source RENAME TO domain_events_source_invalid;
    END IF;
EXCEPTION WHEN lock_not_available THEN
    RAISE EXCEPTION 'could not replace invalid index domain_events_source: another goose run building it, VACUUM, ANALYZE or autovacuum holds codename.domain_events; the version was not recorded, run goose again after that ends'
        USING ERRCODE = 'lock_not_available';
END
$$;
-- +goose StatementEnd
DROP INDEX CONCURRENTLY IF EXISTS codename.domain_events_source_invalid;
CREATE INDEX CONCURRENTLY IF NOT EXISTS domain_events_source ON codename.domain_events (org_id, source, occurred_at DESC, id DESC);
-- +goose StatementBegin
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_index
                   WHERE indexrelid = pg_catalog.to_regclass('codename.domain_events_source') AND indisvalid) THEN
        RAISE EXCEPTION 'index codename.domain_events_source is not valid; the version was not recorded, run goose again after other goose runs end'
            USING ERRCODE = 'object_not_in_prerequisite_state';
    END IF;
END
$$;
-- +goose StatementEnd

-- +goose Down
DROP INDEX CONCURRENTLY IF EXISTS codename.domain_events_source;
