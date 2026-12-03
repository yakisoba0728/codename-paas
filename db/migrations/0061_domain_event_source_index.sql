-- +goose Up
SET LOCAL search_path = codename, pg_catalog;
-- 보류, 재시도, 예약, 롤아웃 기록은 출처로 찾는다. 출처가 없거나 오래된 경우에도 환경 이력 전체를 훑지 않게 한다.
CREATE INDEX domain_events_source ON domain_events (org_id, source, occurred_at DESC, id DESC);

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;
DROP INDEX domain_events_source;
