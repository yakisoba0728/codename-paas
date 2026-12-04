-- queue.Migrate는 rivermigrate Up 이후 goose 전에 상태별 색인을 거래 밖에서 만든다.
-- 같은 큐 이관 잠금 아래 무효 상태 색인을 제거한 뒤 재생성한다.
CREATE INDEX CONCURRENTLY IF NOT EXISTS codename_river_job_available
    ON codename_queue.river_job (queue, priority, scheduled_at, id) WHERE state = 'available';
CREATE INDEX CONCURRENTLY IF NOT EXISTS codename_river_job_scheduled
    ON codename_queue.river_job (priority, scheduled_at, id) WHERE state IN ('retryable', 'scheduled');
CREATE INDEX CONCURRENTLY IF NOT EXISTS codename_river_job_running
    ON codename_queue.river_job (id) WHERE state = 'running';

-- codename_migrator가 권한을 설치한다. INSTALLATION_ID는 고정 설치 UUID다.
BEGIN;
SELECT set_config('app.installation_id', :'INSTALLATION_ID'::uuid::text, true);
REVOKE ALL ON SCHEMA codename_queue FROM PUBLIC;
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA codename_queue FROM PUBLIC;
GRANT USAGE ON SCHEMA codename_queue TO codename_worker;

DO $access$
DECLARE
    runtime_tables constant text[] := ARRAY['river_job', 'river_leader', 'river_notification', 'river_queue'];
    scope_expression text := format('current_setting(%L, true) = %L',
        'app.queue_installation_id', current_setting('app.installation_id')::uuid::text);
    relation text;
BEGIN
    IF (SELECT array_agg(tablename::text ORDER BY tablename COLLATE "C") FROM pg_tables
        WHERE schemaname = 'codename_queue')
        IS DISTINCT FROM ARRAY['river_job', 'river_leader', 'river_migration', 'river_notification', 'river_queue']
    THEN
        RAISE EXCEPTION 'River migration table registry differs from the pinned version';
    END IF;
    FOREACH relation IN ARRAY (runtime_tables || 'river_migration'::text)
    LOOP
        EXECUTE format('ALTER TABLE codename_queue.%I ENABLE ROW LEVEL SECURITY', relation);
        EXECUTE format('ALTER TABLE codename_queue.%I FORCE ROW LEVEL SECURITY', relation);
        EXECUTE format('DROP POLICY IF EXISTS queue_migration ON codename_queue.%I', relation);
        EXECUTE format('CREATE POLICY queue_migration ON codename_queue.%I TO codename_migrator USING (true)', relation);
        IF relation = ANY(runtime_tables) THEN
            EXECUTE format('DROP POLICY IF EXISTS queue_delivery ON codename_queue.%I', relation);
            EXECUTE format('CREATE POLICY queue_delivery ON codename_queue.%I TO codename_worker USING (%s)', relation, scope_expression);
            EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON codename_queue.%I TO codename_worker', relation);
        END IF;
    END LOOP;
END
$access$;

GRANT USAGE ON SEQUENCE codename_queue.river_job_id_seq, codename_queue.river_notification_id_seq TO codename_worker;
GRANT EXECUTE ON FUNCTION codename_queue.river_job_state_in_bitmask(bit, codename_queue.river_job_state) TO codename_worker;
COMMIT;
