-- 설치 관리자 자격으로 한 번 실행한다. 로그인은 배치 환경에서 전용 NOINHERIT 계정에 따로 부여한다.
DO $roles$
DECLARE
    role_name text;
BEGIN
    FOREACH role_name IN ARRAY ARRAY[
        'codename_migrator', 'codename_api', 'codename_worker', 'codename_gateway', 'codename_signer', 'codename_recovery'
    ]
    LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = role_name) THEN
            EXECUTE format('CREATE ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT', role_name);
        END IF;
        IF EXISTS (
            SELECT 1 FROM pg_roles WHERE rolname = role_name
                AND (rolsuper OR rolbypassrls OR rolcanlogin OR rolreplication OR rolcreaterole OR rolcreatedb OR rolinherit)
        ) THEN
            RAISE EXCEPTION 'invalid Codename database role: %', role_name;
        END IF;
    END LOOP;
END
$roles$;
-- +goose 구문이 있는 마이그레이션은 이 스키마 밖에서 goose가 추적한다.
-- 전용 DB에서 DB 관리자가 PUBLIC CONNECT/TEMP 및 PUBLIC schema CREATE를 회수한다.
GRANT CREATE ON DATABASE :"DBNAME" TO codename_migrator;
CREATE SCHEMA IF NOT EXISTS codename_migrations AUTHORIZATION codename_migrator;
REVOKE ALL ON SCHEMA codename_migrations FROM PUBLIC;
CREATE SCHEMA IF NOT EXISTS codename_queue AUTHORIZATION codename_migrator;
REVOKE ALL ON SCHEMA codename_queue FROM PUBLIC;
