-- ① 클러스터 기반 역할 준비. 없으면 superuser 또는 CREATEROLE과 BYPASSRLS를 함께 가진 자격이 필요하다.
-- DBA가 사전 준비한 경우 기존 역할의 속성을 확인하고 대상 DB 소유자가 DB별 권한을 준비한다.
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
            IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = current_user
                AND (rolsuper OR (rolcreaterole AND rolbypassrls))) THEN
                RAISE EXCEPTION 'DBA must prepare Codename cluster roles (CREATEROLE and BYPASSRLS required)'
                    USING ERRCODE = 'insufficient_privilege';
            END IF;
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
