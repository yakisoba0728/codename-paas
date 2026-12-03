-- +goose NO TRANSACTION
-- +goose Up
-- 작업자는 조직마다 주기적으로 가장 오래된 미처리 전달을 잠근다. 보존 중인 처리분은 색인하지 않는다.
-- 정리 블록과 마지막 검사의 이유는 audit_operation_index 이관에 적었다.
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_catalog.pg_index
               WHERE indexrelid = pg_catalog.to_regclass('codename.webhook_pending') AND NOT indisvalid) THEN
        LOCK TABLE codename.webhook_deliveries IN SHARE UPDATE EXCLUSIVE MODE NOWAIT;
        ALTER INDEX codename.webhook_pending RENAME TO webhook_pending_invalid;
    END IF;
EXCEPTION WHEN lock_not_available THEN
    RAISE EXCEPTION 'could not replace invalid index webhook_pending: another goose run building it, VACUUM, ANALYZE or autovacuum holds codename.webhook_deliveries; the version was not recorded, run goose again after that ends'
        USING ERRCODE = 'lock_not_available';
END
$$;
-- +goose StatementEnd
DROP INDEX CONCURRENTLY IF EXISTS codename.webhook_pending_invalid;
CREATE INDEX CONCURRENTLY IF NOT EXISTS webhook_pending ON codename.webhook_deliveries (org_id, received_at, id)
    WHERE processed_at IS NULL;
-- +goose StatementBegin
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_index
                   WHERE indexrelid = pg_catalog.to_regclass('codename.webhook_pending') AND indisvalid) THEN
        RAISE EXCEPTION 'index codename.webhook_pending is not valid; the version was not recorded, run goose again after other goose runs end'
            USING ERRCODE = 'object_not_in_prerequisite_state';
    END IF;
END
$$;
-- +goose StatementEnd

-- +goose Down
DROP INDEX CONCURRENTLY IF EXISTS codename.webhook_pending;
