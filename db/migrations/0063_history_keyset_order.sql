-- +goose Up
SET LOCAL search_path = codename, pg_catalog;
-- 이력 페이지와 직전 정상 릴리스 조회는 (created_at DESC, id DESC) 순서로 끊는다. 인덱스 순서를 같게 맞춰 정렬 없이 앞쪽만 읽는다.
-- 리비전 이력은 범위 열을 모두 앞에 두어, 행 수 추정과 무관하게 범위 유일 키와 정렬보다 싸게 고른다.
CREATE INDEX revisions_history ON revisions (org_id, project_id, environment_id, application_id, created_at DESC, id DESC);
DROP INDEX releases_history;
CREATE INDEX releases_history ON releases (org_id, application_id, created_at DESC, id DESC);

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;
DROP INDEX releases_history;
CREATE INDEX releases_history ON releases (org_id, application_id, created_at DESC, id);
DROP INDEX revisions_history;
