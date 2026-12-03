-- ② 설치·복원 대상 DB의 권한 준비. DB 소유자 또는 해당 권한을 위임받은 자격으로 실행한다.
-- 로그인별 CONNECT와 pg_hba 범위는 설치 관리자가 제한한다.
REVOKE TEMPORARY ON DATABASE :"DBNAME" FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT CREATE ON DATABASE :"DBNAME" TO codename_migrator;
