-- +goose Up
SET LOCAL search_path = codename, pg_catalog;
-- 환경은 프로젝트와 조직을 결정한다. 독립 가정으로 환경 이력을 1행으로 추정하면 범용 계획이 출처 인덱스 대신 환경 이력 전체를 훑는다.
-- dependencies 통계는 값 없이 열 사이의 종속도만 저장한다.
-- CREATE STATISTICS와 ANALYZE는 SHARE UPDATE EXCLUSIVE 잠금만 잡아 읽기와 쓰기를 막지 않으므로 트랜잭션 안에 둔다.
CREATE STATISTICS domain_events_scope (dependencies) ON org_id, project_id, environment_id FROM domain_events;
ANALYZE domain_events;

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;
DROP STATISTICS domain_events_scope;
