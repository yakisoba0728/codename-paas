-- ③ 새 설치에만 사용한다. 복원에서는 아카이브가 스키마를 만든다.
CREATE SCHEMA IF NOT EXISTS codename_migrations AUTHORIZATION codename_migrator;
REVOKE ALL ON SCHEMA codename_migrations FROM PUBLIC;
CREATE SCHEMA IF NOT EXISTS codename_queue AUTHORIZATION codename_migrator;
REVOKE ALL ON SCHEMA codename_queue FROM PUBLIC;
