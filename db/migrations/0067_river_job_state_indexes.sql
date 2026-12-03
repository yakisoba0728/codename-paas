-- +goose NO TRANSACTION
-- +goose Up
-- queue_delivery 정책은 보안 장벽이고 River의 enum 비교(state = ...)는 leakproof가 아니어서 River 기본 인덱스의 조건이 되지 못한다.
-- 상태를 술어로 고정한 부분 인덱스는 술어 증명으로 선택된다. queue.Migrate가 River 설치·갱신 직후 같은 정의를 CONCURRENTLY로 보장하고,
-- 이 이관은 goose만으로 올라오는 기존 River 설치에서 같은 인덱스를 보장한다. River 표가 없으면(새 설치) 아무것도 하지 않는다.
-- DO 블록 안에서는 CONCURRENTLY를 쓸 수 없으므로 인덱스마다 별도 트랜잭션으로 만들고 잠금 대기는 lock_timeout으로 제한한다.
-- queue.Migrate를 goose보다 먼저 실행하면 이 단계는 이미 유효한 인덱스를 확인만 한다.
-- +goose StatementBegin
DO $$
BEGIN
    IF pg_catalog.to_regclass('codename_queue.river_job') IS NULL THEN
        RETURN;
    END IF;
    PERFORM pg_catalog.set_config('lock_timeout', '5s', true);
    IF EXISTS (SELECT FROM pg_catalog.pg_index
               WHERE indexrelid = pg_catalog.to_regclass('codename_queue.codename_river_job_available') AND NOT indisvalid) THEN
        DROP INDEX codename_queue.codename_river_job_available;
    END IF;
    CREATE INDEX IF NOT EXISTS codename_river_job_available ON codename_queue.river_job (queue, priority, scheduled_at, id)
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
    PERFORM pg_catalog.set_config('lock_timeout', '5s', true);
    IF EXISTS (SELECT FROM pg_catalog.pg_index
               WHERE indexrelid = pg_catalog.to_regclass('codename_queue.codename_river_job_scheduled') AND NOT indisvalid) THEN
        DROP INDEX codename_queue.codename_river_job_scheduled;
    END IF;
    CREATE INDEX IF NOT EXISTS codename_river_job_scheduled ON codename_queue.river_job (priority, scheduled_at, id)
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
    PERFORM pg_catalog.set_config('lock_timeout', '5s', true);
    IF EXISTS (SELECT FROM pg_catalog.pg_index
               WHERE indexrelid = pg_catalog.to_regclass('codename_queue.codename_river_job_running') AND NOT indisvalid) THEN
        DROP INDEX codename_queue.codename_river_job_running;
    END IF;
    CREATE INDEX IF NOT EXISTS codename_river_job_running ON codename_queue.river_job (id)
            WHERE state = 'running';
END
$$;
-- +goose StatementEnd

-- +goose Down
DROP INDEX CONCURRENTLY IF EXISTS codename_queue.codename_river_job_available;
DROP INDEX CONCURRENTLY IF EXISTS codename_queue.codename_river_job_scheduled;
DROP INDEX CONCURRENTLY IF EXISTS codename_queue.codename_river_job_running;
