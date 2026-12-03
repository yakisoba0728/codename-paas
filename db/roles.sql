-- ① 설치·복원의 기반 역할 준비. 권한 준비는 대상 DB 소유자 또는 superuser가 맡는다.
-- 배치 환경은 역할별 NOINHERIT 로그인에 WITH INHERIT FALSE, SET TRUE, ADMIN FALSE를 부여한다.
-- 재신뢰 때는 구 로그인의 멤버십·CONNECT를 회수하고 NOLOGIN으로 바꾼 뒤 기존 세션을 종료한다.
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
        ) OR EXISTS (
            SELECT FROM pg_auth_members WHERE member = role_name::regrole
        ) THEN
            RAISE EXCEPTION 'invalid Codename database role: %', role_name;
        END IF;
    END LOOP;
END
$roles$;
