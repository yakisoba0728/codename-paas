-- +goose NO TRANSACTION
-- +goose Up
-- queue_delivery 정책은 보안 장벽이고 River의 enum 비교(state = ...)는 leakproof가 아니어서 River 기본 인덱스의 조건이 되지 못한다.
-- 상태를 술어로 고정한 부분 인덱스는 술어 증명으로 선택된다. queue.Migrate가 River 설치·갱신 직후 같은 정의를 CONCURRENTLY로 보장하고,
-- 이 이관은 goose만으로 올라오는 기존 River 설치에서 같은 인덱스를 보장한다. River 표가 없으면(새 설치) 아무것도 하지 않는다.
-- DO 블록 안에서는 CONCURRENTLY를 쓸 수 없으므로 없거나 INVALID인 인덱스만 별도 트랜잭션에서 만들고 잠금 대기는 lock_timeout으로 제한한다.
-- 유효한 인덱스는 카탈로그만 확인한다. 표 잠금을 요청하면 열린 River 쓰기 뒤에 줄을 서서 이후 쓰기를 모두 멈추기 때문이다.
-- queue.Migrate는 실행 내내 advisory 잠금 codename/queue/migrate를 쥐고 동시 생성 중인 INVALID 인덱스를 만든다.
-- 그 잠금이 잡혀 있으면 그 인덱스를 지우거나 그 생성 뒤에서 기다리지 않고 바로 실패한다. 기다리는 문장의 스냅숏은
-- 동시 생성이 끝나기 전에 기다리는 대상이 되어 서로 기다리게 된다. queue.Migrate가 끝난 뒤 goose를 다시 실행한다.
-- 마지막 블록은 세 인덱스 중 하나라도 유효하지 않으면 버전을 기록하지 않고 실패한다. 블록 사이에 queue.Migrate가 다시 만들기
-- 시작한 인덱스는 끝날 때까지 INVALID이므로, 그 실행이 끝난 뒤 goose를 다시 실행한다.
-- +goose StatementBegin
DO $$
BEGIN
    IF pg_catalog.to_regclass('codename_queue.river_job') IS NULL THEN
        RETURN;
    END IF;
    IF NOT pg_catalog.pg_try_advisory_xact_lock(pg_catalog.hashtextextended('codename/queue/migrate', 0)) THEN
        RAISE EXCEPTION 'queue.Migrate is building the River state indexes; run goose again after it finishes'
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
        RAISE EXCEPTION 'queue.Migrate is building the River state indexes; run goose again after it finishes'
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
        RAISE EXCEPTION 'queue.Migrate is building the River state indexes; run goose again after it finishes'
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
-- +goose StatementBegin
DO $$
DECLARE
    invalid text;
BEGIN
    IF pg_catalog.to_regclass('codename_queue.river_job') IS NULL THEN
        RETURN;
    END IF;
    SELECT pg_catalog.string_agg(index_name, ', ') INTO invalid
    FROM pg_catalog.unnest(ARRAY['codename_queue.codename_river_job_available', 'codename_queue.codename_river_job_scheduled',
                                 'codename_queue.codename_river_job_running']) AS index_name
    WHERE NOT EXISTS (SELECT FROM pg_catalog.pg_index
                      WHERE indexrelid = pg_catalog.to_regclass(index_name) AND indisvalid);
    IF invalid IS NOT NULL THEN
        RAISE EXCEPTION 'index % is not valid; run goose again to rebuild it', invalid
            USING ERRCODE = 'object_not_in_prerequisite_state';
    END IF;
END
$$;
-- +goose StatementEnd

-- +goose Down
DROP INDEX CONCURRENTLY IF EXISTS codename_queue.codename_river_job_available;
DROP INDEX CONCURRENTLY IF EXISTS codename_queue.codename_river_job_scheduled;
DROP INDEX CONCURRENTLY IF EXISTS codename_queue.codename_river_job_running;
