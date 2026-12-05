-- +goose NO TRANSACTION
-- +goose Up
-- D-029 보강: 라우트 퇴역 이력(B6-02)은 edge와 cluster-connector의 ApplyRoute 의도다.
-- 두 역할 부분 인덱스를 먼저 유효하게 만들고, 유효해진 뒤에만 edge 전용 인덱스를 지운다.
-- 정리 블록과 마지막 검사의 이유는 audit_operation_index 이관에 적었다.
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_catalog.pg_index
               WHERE indexrelid = pg_catalog.to_regclass('codename.signing_route_history') AND NOT indisvalid) THEN
        LOCK TABLE codename.step_signing_intents IN SHARE UPDATE EXCLUSIVE MODE NOWAIT;
        ALTER INDEX codename.signing_route_history RENAME TO signing_route_history_invalid;
    END IF;
EXCEPTION WHEN lock_not_available THEN
    RAISE EXCEPTION 'could not replace invalid index signing_route_history: another goose run building it, VACUUM, ANALYZE or autovacuum holds codename.step_signing_intents; the version was not recorded, run goose again after that ends'
        USING ERRCODE = 'lock_not_available';
END
$$;
-- +goose StatementEnd
DROP INDEX CONCURRENTLY IF EXISTS codename.signing_route_history_invalid;
CREATE INDEX CONCURRENTLY IF NOT EXISTS signing_route_history ON codename.step_signing_intents (org_id, resource_id, resource_generation)
    WHERE authorized_action = 'ApplyRoute' AND role IN ('edge', 'cluster-connector');
-- +goose StatementBegin
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_index
                   WHERE indexrelid = pg_catalog.to_regclass('codename.signing_route_history') AND indisvalid AND indisready) THEN
        RAISE EXCEPTION 'index codename.signing_route_history is not valid; the version was not recorded, run goose again after other goose runs end'
            USING ERRCODE = 'object_not_in_prerequisite_state';
    END IF;
END
$$;
-- +goose StatementEnd
DROP INDEX CONCURRENTLY IF EXISTS codename.signing_edge_route_history;

-- +goose Down
CREATE INDEX CONCURRENTLY IF NOT EXISTS signing_edge_route_history ON codename.step_signing_intents (org_id, resource_id, resource_generation)
    WHERE role = 'edge' AND authorized_action = 'ApplyRoute';
-- +goose StatementBegin
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_index
                   WHERE indexrelid = pg_catalog.to_regclass('codename.signing_edge_route_history') AND indisvalid AND indisready) THEN
        RAISE EXCEPTION 'index codename.signing_edge_route_history must be valid before signing_route_history is dropped'
            USING ERRCODE = 'object_not_in_prerequisite_state';
    END IF;
END
$$;
-- +goose StatementEnd
DROP INDEX CONCURRENTLY IF EXISTS codename.signing_route_history;
