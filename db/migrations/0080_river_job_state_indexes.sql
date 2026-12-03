-- +goose NO TRANSACTION
-- +goose Up
-- queue_delivery 정책은 보안 장벽이고 River의 enum 비교(state = ...)는 leakproof가 아니어서 River 기본 인덱스의 조건이 되지 못한다.
-- 상태를 술어로 고정한 부분 인덱스는 술어 증명으로 선택된다. queue.Migrate가 River 설치·갱신 직후 같은 정의를 CONCURRENTLY로 보장하고,
-- 이 이관은 goose만으로 올라오는 기존 River 설치에서 같은 인덱스를 보장한다. River 표가 없으면(새 설치) 아무것도 하지 않는다.
-- DO 블록 안에서는 CONCURRENTLY를 쓸 수 없으므로 없거나 INVALID인 인덱스만 별도 트랜잭션에서 만들고 잠금 대기는 lock_timeout으로 제한한다.
-- 유효한 인덱스는 카탈로그만 확인한다. 표 잠금을 요청하면 열린 River 쓰기 뒤에 줄을 서서 이후 쓰기를 모두 멈추기 때문이다.
-- queue.Migrate는 실행 내내 advisory 잠금 codename/queue/migrate를 쥐고 인덱스를 동시 생성한다. 블록도 그 잠금을 먼저 시도해, 잡혀 있으면
-- 생성 중인 인덱스를 지우거나 그 생성 뒤에서 기다리지 않고 바로 실패한다. 기다리면 서로 멈추는 이유는 audit_operation_index 이관에 적었다.
-- +goose StatementBegin
DO $$
BEGIN
    IF pg_catalog.to_regclass('codename_queue.river_job') IS NULL THEN
        RETURN;
    END IF;
    IF NOT pg_catalog.pg_try_advisory_xact_lock(pg_catalog.hashtextextended('codename/queue/migrate', 0)) THEN
        RAISE EXCEPTION 'queue.Migrate or another goose run is building the River state indexes; the version was not recorded, run goose again after it ends'
            USING ERRCODE = 'lock_not_available';
    END IF;
    IF EXISTS (SELECT FROM pg_catalog.pg_index
               WHERE indexrelid = pg_catalog.to_regclass('codename_queue.codename_river_job_available') AND indisvalid) THEN
        RETURN;
    END IF;
    PERFORM pg_catalog.set_config('lock_timeout', '5s', true);
    DROP INDEX IF EXISTS codename_queue.codename_river_job_available;
    CREATE INDEX codename_river_job_available ON codename_queue.river_job (queue, priority, scheduled_at, id)
            WHERE state = 'available';
END
$$;
-- +goose StatementEnd
-- +goose StatementBegin
DO $$
BEGIN
    IF pg_catalog.to_regclass('codename_queue.river_job') IS NULL THEN
        RETURN;
    END IF;
    IF NOT pg_catalog.pg_try_advisory_xact_lock(pg_catalog.hashtextextended('codename/queue/migrate', 0)) THEN
        RAISE EXCEPTION 'queue.Migrate or another goose run is building the River state indexes; the version was not recorded, run goose again after it ends'
            USING ERRCODE = 'lock_not_available';
    END IF;
    IF EXISTS (SELECT FROM pg_catalog.pg_index
               WHERE indexrelid = pg_catalog.to_regclass('codename_queue.codename_river_job_scheduled') AND indisvalid) THEN
        RETURN;
    END IF;
    PERFORM pg_catalog.set_config('lock_timeout', '5s', true);
    DROP INDEX IF EXISTS codename_queue.codename_river_job_scheduled;
    CREATE INDEX codename_river_job_scheduled ON codename_queue.river_job (priority, scheduled_at, id)
            WHERE state IN ('retryable', 'scheduled');
END
$$;
-- +goose StatementEnd
-- +goose StatementBegin
DO $$
BEGIN
    IF pg_catalog.to_regclass('codename_queue.river_job') IS NULL THEN
        RETURN;
    END IF;
    IF NOT pg_catalog.pg_try_advisory_xact_lock(pg_catalog.hashtextextended('codename/queue/migrate', 0)) THEN
        RAISE EXCEPTION 'queue.Migrate or another goose run is building the River state indexes; the version was not recorded, run goose again after it ends'
            USING ERRCODE = 'lock_not_available';
    END IF;
    IF EXISTS (SELECT FROM pg_catalog.pg_index
               WHERE indexrelid = pg_catalog.to_regclass('codename_queue.codename_river_job_running') AND indisvalid) THEN
        RETURN;
    END IF;
    PERFORM pg_catalog.set_config('lock_timeout', '5s', true);
    DROP INDEX IF EXISTS codename_queue.codename_river_job_running;
    CREATE INDEX codename_river_job_running ON codename_queue.river_job (id)
            WHERE state = 'running';
END
$$;
-- +goose StatementEnd

-- +goose Down
DROP INDEX CONCURRENTLY IF EXISTS codename_queue.codename_river_job_available;
DROP INDEX CONCURRENTLY IF EXISTS codename_queue.codename_river_job_scheduled;
DROP INDEX CONCURRENTLY IF EXISTS codename_queue.codename_river_job_running;
