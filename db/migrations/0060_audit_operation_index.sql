-- +goose Up
SET LOCAL search_path = codename, pg_catalog;
-- 작업 상세의 위험 상승 사유 조회와 (org_id, operation_id) 외래 키 검사가 조직 감사 이력 전체를 훑지 않게 한다.
CREATE INDEX audit_events_operation ON audit_events (org_id, operation_id, id) WHERE operation_id IS NOT NULL;

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;
DROP INDEX audit_events_operation;
