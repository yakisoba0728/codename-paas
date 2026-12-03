-- +goose Up
SET LOCAL search_path = codename, pg_catalog;
-- 작업자는 조직마다 주기적으로 가장 오래된 미처리 전달을 잠근다. 보존 중인 처리분은 색인하지 않는다.
CREATE INDEX webhook_pending ON webhook_deliveries (org_id, received_at, id) WHERE processed_at IS NULL;

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;
DROP INDEX webhook_pending;
