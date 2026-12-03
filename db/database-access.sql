-- ② 설치·복원 대상 DB 권한 준비. DB 소유자 또는 superuser로 실행한다.
DO $access$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_database d JOIN pg_roles r ON r.rolname = session_user
        WHERE d.datname = current_database() AND (d.datdba = r.oid OR r.rolsuper)) THEN
        RAISE EXCEPTION 'database permission preparation requires the target database owner or a superuser'
            USING ERRCODE = '42501';
    END IF;
END
$access$;
REVOKE CONNECT ON DATABASE :"DBNAME" FROM PUBLIC;
REVOKE TEMPORARY ON DATABASE :"DBNAME" FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT CREATE ON DATABASE :"DBNAME" TO codename_migrator;
