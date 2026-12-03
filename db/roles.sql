-- 설치 관리자 자격으로 한 번 실행한다. 로그인은 배치 환경에서 전용 NOINHERIT 계정에 따로 부여한다.
DO $roles$
DECLARE
    role_name text;
BEGIN
    FOREACH role_name IN ARRAY ARRAY[
        'codename_migrator', 'codename_api', 'codename_worker', 'codename_gateway', 'codename_signer', 'codename_recovery',
        'codename_backup'
    ]
    LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = role_name) THEN
            EXECUTE format('CREATE ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOINHERIT %s',
                role_name, CASE role_name WHEN 'codename_backup' THEN 'BYPASSRLS' ELSE 'NOBYPASSRLS' END);
        END IF;
        IF EXISTS (
            SELECT 1 FROM pg_roles WHERE rolname = role_name
                AND (rolsuper OR rolcanlogin OR rolreplication OR rolcreaterole OR rolcreatedb OR rolinherit
                    OR rolbypassrls <> (role_name = 'codename_backup'))
        ) THEN
            RAISE EXCEPTION 'invalid Codename database role: %', role_name;
        END IF;
    END LOOP;
END
$roles$;
-- +goose 구문이 있는 마이그레이션은 이 스키마 밖에서 goose가 추적한다.
-- 덤프 자격이 PUBLIC을 통해 DDL 권한을 얻지 않도록 전용 DB를 초기화한다.
-- 로그인별 CONNECT/pg_hba 범위는 설치 관리자가 제한한다.
REVOKE TEMPORARY ON DATABASE :"DBNAME" FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT CREATE ON DATABASE :"DBNAME" TO codename_migrator;
CREATE SCHEMA IF NOT EXISTS codename_migrations AUTHORIZATION codename_migrator;
REVOKE ALL ON SCHEMA codename_migrations FROM PUBLIC;
CREATE SCHEMA IF NOT EXISTS codename_queue AUTHORIZATION codename_migrator;
REVOKE ALL ON SCHEMA codename_queue FROM PUBLIC;
