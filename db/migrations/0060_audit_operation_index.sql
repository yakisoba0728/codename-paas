-- +goose NO TRANSACTION
-- +goose Up
-- 작업 상세의 위험 상승 사유 조회와 (org_id, operation_id) 외래 키 검사가 조직 감사 이력 전체를 훑지 않게 한다.
-- 쓰기를 막지 않도록 CONCURRENTLY로 만든다. 실패한 동시 생성은 같은 이름의 INVALID 인덱스를 남기므로,
-- 다시 실행하면 그 인덱스를 다른 이름으로 옮겨 CONCURRENTLY로 지운 뒤 새로 만든다. 유효한 인덱스는 그대로 둔다.
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_catalog.pg_index
               WHERE indexrelid = pg_catalog.to_regclass('codename.audit_events_operation') AND NOT indisvalid) THEN
        ALTER INDEX codename.audit_events_operation RENAME TO audit_events_operation_invalid;
    END IF;
END
$$;
-- +goose StatementEnd
DROP INDEX CONCURRENTLY IF EXISTS codename.audit_events_operation_invalid;
CREATE INDEX CONCURRENTLY IF NOT EXISTS audit_events_operation ON codename.audit_events (org_id, operation_id, id)
    WHERE operation_id IS NOT NULL;

-- +goose Down
DROP INDEX CONCURRENTLY IF EXISTS codename.audit_events_operation;
