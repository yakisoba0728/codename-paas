-- +goose NO TRANSACTION
-- +goose Up
-- 작업 상세의 위험 상승 사유 조회와 (org_id, operation_id) 외래 키 검사가 조직 감사 이력 전체를 훑지 않게 한다.
-- 쓰기를 막지 않도록 CONCURRENTLY로 만든다. 실패한 동시 생성이 남긴 같은 이름의 INVALID 인덱스는 다시 실행할 때 다른 이름으로 옮겨
-- CONCURRENTLY로 지운 뒤 새로 만든다. goose는 실행끼리 잠그지 않으므로 그 인덱스는 겹친 실행이 아직 만들고 있는 것일 수 있다.
-- 동시 생성은 끝날 때까지 표에 SHARE UPDATE EXCLUSIVE를 쥐고, 그 잠금을 기다리는 문장의 스냅숏이 끝나기를 기다리므로 둘은 서로 멈춘다.
-- 그래서 이름을 옮기기 전에 같은 잠금을 NOWAIT로 잡는다. 겹친 실행이 남긴 INVALID 인덱스는 IF NOT EXISTS가 건너뛰므로
-- 마지막 블록이 유효성을 확인해 버전 기록을 막는다. goose는 오류의 HINT 없이 메시지만 출력하므로 원인과 재시도 안내를 메시지에 담는다.
-- 다른 온라인 인덱스 이관도 이 순서를 따른다.
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_catalog.pg_index
               WHERE indexrelid = pg_catalog.to_regclass('codename.audit_events_operation') AND NOT indisvalid) THEN
        LOCK TABLE codename.audit_events IN SHARE UPDATE EXCLUSIVE MODE NOWAIT;
        ALTER INDEX codename.audit_events_operation RENAME TO audit_events_operation_invalid;
    END IF;
EXCEPTION WHEN lock_not_available THEN
    RAISE EXCEPTION 'could not replace invalid index audit_events_operation: another goose run building it, VACUUM, ANALYZE or autovacuum holds codename.audit_events; the version was not recorded, run goose again after that ends'
        USING ERRCODE = 'lock_not_available';
END
$$;
-- +goose StatementEnd
DROP INDEX CONCURRENTLY IF EXISTS codename.audit_events_operation_invalid;
CREATE INDEX CONCURRENTLY IF NOT EXISTS audit_events_operation ON codename.audit_events (org_id, operation_id, id)
    WHERE operation_id IS NOT NULL;
-- +goose StatementBegin
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_index
                   WHERE indexrelid = pg_catalog.to_regclass('codename.audit_events_operation') AND indisvalid) THEN
        RAISE EXCEPTION 'index codename.audit_events_operation is not valid; the version was not recorded, run goose again after other goose runs end'
            USING ERRCODE = 'object_not_in_prerequisite_state';
    END IF;
END
$$;
-- +goose StatementEnd

-- +goose Down
DROP INDEX CONCURRENTLY IF EXISTS codename.audit_events_operation;
