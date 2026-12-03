-- +goose NO TRANSACTION
-- +goose Up
-- queue_delivery 정책은 보안 장벽이고 River의 enum 비교(state = ...)는 leakproof가 아니어서 River 기본 인덱스의 조건이 되지 못한다.
-- 상태를 술어로 고정한 부분 인덱스는 술어 증명으로 선택된다. queue.Migrate가 River 설치·갱신 직후 같은 정의를 CONCURRENTLY로 보장하고,
-- 이 이관은 goose만으로 올라오는 기존 River 설치에서 같은 인덱스를 보장한다. River 표가 없으면(새 설치) 인덱스를 만들지 않는다.
-- DO 블록 안에서는 CONCURRENTLY를 쓸 수 없으므로 없거나 INVALID인 인덱스만 별도 트랜잭션에서 만들고 잠금 대기는 lock_timeout으로 제한한다.
-- 그 시간을 넘기면 goose가 출력하는 메시지에 대상 인덱스와 재시도 방법을 담아 실패한다.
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
    BEGIN
        DROP INDEX IF EXISTS codename_queue.codename_river_job_available;
        CREATE INDEX codename_river_job_available ON codename_queue.river_job (queue, priority, scheduled_at, id)
                WHERE state = 'available';
    EXCEPTION WHEN lock_not_available THEN
        RAISE EXCEPTION 'could not build River state index codename_queue.codename_river_job_available: a transaction held codename_queue.river_job past lock_timeout 5s; the version was not recorded, run goose again after it ends or run queue.Migrate first'
            USING ERRCODE = 'lock_not_available';
    END;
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
    BEGIN
        DROP INDEX IF EXISTS codename_queue.codename_river_job_scheduled;
        CREATE INDEX codename_river_job_scheduled ON codename_queue.river_job (priority, scheduled_at, id)
                WHERE state IN ('retryable', 'scheduled');
    EXCEPTION WHEN lock_not_available THEN
        RAISE EXCEPTION 'could not build River state index codename_queue.codename_river_job_scheduled: a transaction held codename_queue.river_job past lock_timeout 5s; the version was not recorded, run goose again after it ends or run queue.Migrate first'
            USING ERRCODE = 'lock_not_available';
    END;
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
    BEGIN
        DROP INDEX IF EXISTS codename_queue.codename_river_job_running;
        CREATE INDEX codename_river_job_running ON codename_queue.river_job (id)
                WHERE state = 'running';
    EXCEPTION WHEN lock_not_available THEN
        RAISE EXCEPTION 'could not build River state index codename_queue.codename_river_job_running: a transaction held codename_queue.river_job past lock_timeout 5s; the version was not recorded, run goose again after it ends or run queue.Migrate first'
            USING ERRCODE = 'lock_not_available';
    END;
END
$$;
-- +goose StatementEnd
-- 새 설치에서는 앞 블록들이 River 표 없이 끝난 뒤 queue.Migrate가 표를 만들고 인덱스 생성 도중 멈출 수 있다. 그 순서에서 버전을 기록하면
-- goose를 다시 실행해도 앞 블록이 돌지 않는다. 그래서 마지막 블록은 잠금을 다시 시도하고, 표가 있으면 세 인덱스가 모두 유효할 때만
-- 버전을 기록하게 한다. 이 블록 뒤 버전 기록 전에 시작한 queue.Migrate는 goose 다음에 실행한 것과 같아 표와 인덱스를 스스로 만든다.
-- +goose StatementBegin
DO $$
DECLARE
    invalid text;
BEGIN
    IF NOT pg_catalog.pg_try_advisory_xact_lock(pg_catalog.hashtextextended('codename/queue/migrate', 0)) THEN
        RAISE EXCEPTION 'queue.Migrate or another goose run is building the River state indexes; the version was not recorded, run goose again after it ends'
            USING ERRCODE = 'lock_not_available';
    END IF;
    IF pg_catalog.to_regclass('codename_queue.river_job') IS NULL THEN
        RETURN;
    END IF;
    SELECT pg_catalog.string_agg(index_name, ', ') INTO invalid
    FROM pg_catalog.unnest(ARRAY['codename_queue.codename_river_job_available', 'codename_queue.codename_river_job_scheduled',
                                 'codename_queue.codename_river_job_running']) AS index_name
    WHERE NOT EXISTS (SELECT FROM pg_catalog.pg_index
                      WHERE indexrelid = pg_catalog.to_regclass(index_name) AND indisvalid);
    IF invalid IS NOT NULL THEN
        RAISE EXCEPTION 'River state indexes % are not valid because queue.Migrate created the River tables during this run; the version was not recorded, run goose again to build them', invalid
            USING ERRCODE = 'object_not_in_prerequisite_state';
    END IF;
END
$$;
-- +goose StatementEnd

-- +goose Down
DROP INDEX CONCURRENTLY IF EXISTS codename_queue.codename_river_job_available;
DROP INDEX CONCURRENTLY IF EXISTS codename_queue.codename_river_job_scheduled;
DROP INDEX CONCURRENTLY IF EXISTS codename_queue.codename_river_job_running;
