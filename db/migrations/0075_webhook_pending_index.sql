-- +goose NO TRANSACTION
-- +goose Up
-- 작업자는 조직마다 주기적으로 가장 오래된 미처리 전달을 잠근다. 보존 중인 처리분은 색인하지 않는다.
-- 쓰기를 막지 않도록 CONCURRENTLY로 만든다. 실패한 동시 생성은 같은 이름의 INVALID 인덱스를 남기므로,
-- 다시 실행하면 그 인덱스를 다른 이름으로 옮겨 CONCURRENTLY로 지운 뒤 새로 만든다. 유효한 인덱스는 그대로 둔다.
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_catalog.pg_index
               WHERE indexrelid = pg_catalog.to_regclass('codename.webhook_pending') AND NOT indisvalid) THEN
        ALTER INDEX codename.webhook_pending RENAME TO webhook_pending_invalid;
    END IF;
END
$$;
-- +goose StatementEnd
DROP INDEX CONCURRENTLY IF EXISTS codename.webhook_pending_invalid;
CREATE INDEX CONCURRENTLY IF NOT EXISTS webhook_pending ON codename.webhook_deliveries (org_id, received_at, id)
    WHERE processed_at IS NULL;

-- +goose Down
DROP INDEX CONCURRENTLY IF EXISTS codename.webhook_pending;
