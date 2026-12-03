-- ① 설치·복원의 기반 역할 준비. 전용 NOINHERIT 로그인과 SET 멤버십은 배치 환경에서 부여한다.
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
