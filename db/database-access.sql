-- ② 설치·복원 대상 DB의 권한 준비. 대상 DB에 소유자 또는 superuser로 연결한다.
-- 복원에서는 새 복구 로그인에만 먼저 CONNECT를 준다. 그 로그인으로 잠금과 초기 단계를 커밋하고 재조회한 뒤 나머지 새 로그인에 CONNECT를 준다.
SELECT current_database() = :'DBNAME' AND (role.rolsuper OR db.datdba = role.oid) AS codename_can_prepare
FROM pg_database AS db CROSS JOIN pg_roles AS role
WHERE db.datname = current_database() AND role.rolname = current_user
\gset
\if :codename_can_prepare
BEGIN;
REVOKE TEMPORARY ON DATABASE :"DBNAME" FROM PUBLIC;
REVOKE CONNECT ON DATABASE :"DBNAME" FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT CREATE ON DATABASE :"DBNAME" TO codename_migrator;
COMMIT;
\else
DO $access$
BEGIN
    RAISE EXCEPTION 'target database owner or superuser required to prepare database privileges'
        USING ERRCODE = 'insufficient_privilege';
END
$access$;
\endif
