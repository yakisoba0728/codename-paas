#!/usr/bin/env bash
# QA 러너가 만든 네트워크 없는 PostgreSQL 컨테이너에서만 실행한다.
set -euo pipefail
verification=$(cd -- "$(dirname -- "$0")" && pwd)
container=${1:?검증용 PostgreSQL 컨테이너}
restore=codename_qa_restore
artifact=$(docker exec "$container" mktemp /tmp/codename-qa-dump.XXXXXX)
created=0
cleanup() {
    if (( created )); then docker exec "$container" dropdb -U postgres "$restore"; fi
    docker exec "$container" rm -f -- "$artifact"
}
trap cleanup EXIT

admin() { docker exec -i "$container" psql -X -v ON_ERROR_STOP=1 -U postgres "$@"; }
backup() { docker exec -i "$container" psql -X -v ON_ERROR_STOP=1 -U backup_login -d codename "$@"; }
admin -d codename -q <<'SQL'
CREATE ROLE backup_login LOGIN NOINHERIT;
GRANT codename_backup TO backup_login WITH INHERIT FALSE, SET TRUE;
-- migrate 이후 만든 객체에도 기본 권한이 실제 적용되는지 확인한다.
BEGIN;
SET LOCAL ROLE codename_migrator;
SELECT format('CREATE TABLE %I.qa_future_table (id integer); CREATE SEQUENCE %I.qa_future_sequence;', schema, schema)
FROM unnest(ARRAY['codename','codename_queue','codename_migrations']) AS schema
\gexec
COMMIT;
SQL
admin -d codename -q < "$verification/db-backup-acl.sql"
admin -d codename -q <<'SQL'
SET ROLE codename_migrator;
SELECT format('DROP TABLE %I.qa_future_table; DROP SEQUENCE %I.qa_future_sequence;', schema, schema)
FROM unnest(ARRAY['codename','codename_queue','codename_migrations']) AS schema
\gexec
SQL

deny() {
    local label=$1 statement=$2 log
    if log=$(backup -v VERBOSITY=verbose -c "SET ROLE codename_backup; $statement" 2>&1); then
        echo "$label: 예상한 거부가 발생하지 않았습니다." >&2
        exit 1
    fi
    if [[ $log != *42501* ]]; then
        printf '%s\n' "$log" >&2
        exit 1
    fi
    echo "$label: 42501 거부"
}
deny BAK-INSERT "INSERT INTO codename.receipt_inbox (org_id,frame) VALUES ('00000000-0000-4000-8000-00000000000a',decode('01','hex'))"
deny BAK-UPDATE 'UPDATE codename.organizations SET policy_generation=policy_generation'
deny BAK-DELETE 'DELETE FROM codename.organizations'
deny BAK-TRUNCATE 'TRUNCATE codename.receipt_inbox'
deny BAK-CREATE 'CREATE TABLE codename.qa_forbidden (id integer)'
deny BAK-TEMP 'CREATE TEMP TABLE qa_forbidden (id integer)'
deny BAK-ALTER 'ALTER TABLE codename.organizations DISABLE ROW LEVEL SECURITY'
deny BAK-SEQUENCE "SELECT nextval('codename.audit_events_id_seq')"
deny BAK-SET-ROLE 'SET ROLE codename_migrator'
deny BAK-PUBLIC 'CREATE TABLE public.qa_forbidden (id integer)'

[[ $(backup -Atq -c 'SET ROLE codename_backup; SELECT count(*) FROM codename.organizations') -ge 2 ]]
docker exec "$container" pg_dump -U backup_login --role=codename_backup -d codename --format=custom \
    --schema=codename --schema=codename_queue --schema=codename_migrations --file="$artifact"
docker exec "$container" createdb -U postgres "$restore"
created=1
admin -d "$restore" -q -c "REVOKE TEMPORARY ON DATABASE $restore FROM PUBLIC; REVOKE ALL ON SCHEMA public FROM PUBLIC"
docker exec "$container" pg_restore -U postgres -d "$restore" --exit-on-error "$artifact"

counts() {
    "$@" -Atq <<'SQL'
SELECT format('SELECT %L || count(*) FROM %I.%I;', n.nspname || '.' || c.relname || '|', n.nspname, c.relname)
FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
WHERE c.relkind IN ('r','p') AND n.nspname IN ('codename','codename_queue','codename_migrations')
ORDER BY n.nspname COLLATE "C", c.relname COLLATE "C"
\gexec
SQL
}
before=$(counts admin -d codename)
after=$(counts admin -d "$restore")
diff -u <(printf '%s\n' "$before") <(printf '%s\n' "$after")
admin -d "$restore" -q < "$verification/db-backup-acl.sql"
[[ $(admin -d "$restore" -Atqc "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
    WHERE c.relkind='r' AND n.nspname IN ('codename','codename_queue') AND NOT (c.relrowsecurity AND c.relforcerowsecurity)") == 0 ]]
printf '덤프 복원 행 수 일치 %s표\n' "$(printf '%s\n' "$after" | wc -l)"
