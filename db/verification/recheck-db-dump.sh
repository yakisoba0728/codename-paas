#!/usr/bin/env bash
# QA 러너가 만든 네트워크 없는 PostgreSQL 컨테이너에서만 실행한다.
set -euo pipefail
verification=$(cd -- "$(dirname -- "$0")" && pwd)
schema=$(dirname -- "$verification")/schema
container=${1:?검증용 PostgreSQL 컨테이너}
case "$container" in cn-bp7-*) ;; *) exit 2 ;; esac
cold="$container-cold"
bundle=codename_qa_restore
external=codename_qa_external
artifact=$(docker exec "$container" mktemp /tmp/codename-qa-dump.XXXXXX)
created=()
cleanup() {
    if [[ -n ${cold_id:-} ]]; then docker stop "$cold_id" >/dev/null 2>&1 || true; fi
    for database in "${created[@]}"; do
        docker exec "$container" dropdb -U postgres "$database"
    done
    docker exec "$container" rm -f -- "$artifact"
}
trap cleanup EXIT

admin() { docker exec -i "$container" psql -X -v ON_ERROR_STOP=1 -U postgres "$@"; }
backup() { docker exec -i "$container" psql -X -v ON_ERROR_STOP=1 -U backup_login -d codename "$@"; }
admin -d codename -q <<'SQL'
CREATE ROLE backup_login LOGIN NOINHERIT;
GRANT codename_backup TO backup_login WITH INHERIT FALSE, SET TRUE, ADMIN FALSE;
GRANT CONNECT ON DATABASE codename TO backup_login;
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
docker exec "$container" createdb -U postgres "$bundle"
created+=("$bundle")
for phase in roles database-access; do
    admin -d "$bundle" -v DBNAME="$bundle" -q < "$schema/$phase.sql"
done
docker exec "$container" pg_restore -U postgres --role=codename_migrator -d "$bundle" \
    --single-transaction --exit-on-error "$artifact"

# 기반 역할이 없는 별도 클러스터에서 CREATEROLE만 가진 DB 소유자를 검사한다.
cold_id=$(docker run -d --rm --network none --name "$cold" -e POSTGRES_HOST_AUTH_METHOD=trust \
    postgres@sha256:64c8b0d31e4ab6ea665e8426ea406a94bf52de3c05b3a4a8bf713704eefa9328)
for ((i=0; i<45; i++)); do
    if docker exec "$cold_id" pg_isready -q -h 127.0.0.1 -U postgres; then break; fi
    sleep 1
done
docker exec "$cold_id" psql -X -U postgres -v ON_ERROR_STOP=1 -c 'CREATE ROLE cold_owner LOGIN CREATEROLE NOBYPASSRLS'
docker exec "$cold_id" createdb -U postgres -O cold_owner codename
if detail=$(docker exec -i "$cold_id" psql -X -U cold_owner -d codename -v ON_ERROR_STOP=1 -v VERBOSITY=verbose < "$schema/roles.sql" 2>&1); then
    echo '냉시작 준비 자격이 거부되지 않았습니다.' >&2
    exit 1
fi
[[ $detail == *42501*'DBA must prepare'* ]]
[[ $(docker exec "$cold_id" psql -XAt -U postgres -c "SELECT count(*) FROM pg_roles WHERE rolname LIKE 'codename_%'") == 0 ]]
echo '냉시작: CREATEROLE만 가진 DB 소유자 거부, DBA 안내'
echo '기반 역할 사전 준비: 비슈퍼유저 DB 소유자 복원'
admin -d postgres -q <<'SQL'
CREATE ROLE external_restore_login LOGIN NOINHERIT NOSUPERUSER;
CREATE ROLE create_only_login LOGIN NOINHERIT NOSUPERUSER;
CREATE ROLE old_recovery_login LOGIN NOINHERIT NOSUPERUSER;
GRANT codename_migrator TO external_restore_login, create_only_login WITH INHERIT FALSE, SET TRUE, ADMIN FALSE;
GRANT codename_recovery TO old_recovery_login WITH INHERIT FALSE, SET TRUE, ADMIN FALSE;
SQL
docker exec "$container" createdb -U postgres -O external_restore_login "$external"
created+=("$external")
external_db() {
    local login=$1
    shift
    docker exec -i "$container" psql -X -v ON_ERROR_STOP=1 -U "$login" -d "$external" "$@"
}
admin -d "$external" -v DBNAME="$external" -q <<'SQL'
GRANT CREATE ON DATABASE :"DBNAME" TO create_only_login;
GRANT CONNECT ON DATABASE :"DBNAME" TO old_recovery_login;
SQL
[[ $(external_db create_only_login -Atqc "SELECT has_database_privilege(current_user, current_database(), 'CREATE')") == t ]]
external_db create_only_login -qc 'SET ROLE codename_migrator; RESET ROLE'
if detail=$(external_db create_only_login -v DBNAME="$external" -v VERBOSITY=verbose -q < "$schema/database-access.sql" 2>&1); then
    echo 'CREATE만 위임받은 로그인으로 권한 준비가 성공했습니다.' >&2
    exit 1
fi
[[ $detail == *42501* ]]
admin -d postgres -qc 'REVOKE codename_migrator FROM create_only_login'

for phase in roles database-access; do
    external_db external_restore_login -v DBNAME="$external" -q < "$schema/$phase.sql"
done
external_db external_restore_login -qc 'SET ROLE codename_migrator; RESET ROLE'
[[ $(external_db external_restore_login -Atq <<'SQL'
SELECT has_database_privilege('codename_migrator', current_database(), 'CREATE')
    AND NOT EXISTS (SELECT FROM aclexplode(coalesce(datacl, acldefault('d', datdba)))
        WHERE grantee = 0 AND privilege_type IN ('TEMPORARY', 'CONNECT'))
    AND NOT EXISTS (SELECT FROM pg_namespace,
        LATERAL aclexplode(coalesce(nspacl, acldefault('n', nspowner)))
        WHERE nspname = 'public' AND grantee = 0 AND privilege_type = 'CREATE')
FROM pg_database WHERE datname = current_database();
SQL
) == t ]]
docker exec "$container" pg_restore -U external_restore_login --role=codename_migrator -d "$external" \
    --single-transaction --exit-on-error "$artifact"
admin -d postgres -qc 'REVOKE codename_migrator FROM external_restore_login'

counts() {
    "$@" -Atq <<'SQL'
SELECT format('SELECT %L || count(*) FROM %I.%I;', n.nspname || '.' || c.relname || '|', n.nspname, c.relname)
FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
WHERE c.relkind IN ('r','p') AND n.nspname IN ('codename','codename_queue','codename_migrations')
ORDER BY n.nspname COLLATE "C", c.relname COLLATE "C"
\gexec
SQL
}
org_counts() {
    admin -d "$1" -Atq <<'SQL'
SELECT format('SELECT %L, org_id, count(*) FROM %I.%I GROUP BY org_id ORDER BY org_id;',
    n.nspname || '.' || c.relname, n.nspname, c.relname)
FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
JOIN pg_attribute a ON a.attrelid=c.oid AND a.attname='org_id' AND NOT a.attisdropped
WHERE c.relkind IN ('r','p') AND n.nspname='codename'
ORDER BY c.relname COLLATE "C"
\gexec
SELECT 'codename.organizations', id, count(*) FROM codename.organizations GROUP BY id ORDER BY id;
SQL
}
rls() {
    admin -d "$1" -Atq <<'SQL'
SELECT n.nspname,c.relname,c.relowner::regrole,c.relrowsecurity,c.relforcerowsecurity
FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
WHERE c.relkind='r' AND n.nspname IN ('codename','codename_queue','codename_migrations') ORDER BY 1,2;
SELECT n.nspname,c.relname,p.polname,p.polpermissive,
    (SELECT array_agg(role_oid::regrole::text ORDER BY role_oid::regrole::text)
        FROM unnest(p.polroles) AS role_oid),
    p.polcmd,pg_get_expr(p.polqual,p.polrelid,true),pg_get_expr(p.polwithcheck,p.polrelid,true)
FROM pg_policy p JOIN pg_class c ON c.oid=p.polrelid
JOIN pg_namespace n ON n.oid=c.relnamespace
WHERE n.nspname IN ('codename','codename_queue') ORDER BY 1,2,3;
SQL
}
registry() { admin -d "$1" -Atq < "$verification/db-registry.sql"; }
before=$(counts admin -d codename)
source_orgs=$(org_counts codename)
source_rls=$(rls codename)
source_acl=$(registry codename)
for database in "$bundle" "$external"; do
    after=$(counts admin -d "$database")
    restored_orgs=$(org_counts "$database")
    restored_rls=$(rls "$database")
    restored_acl=$(registry "$database")
    diff -u <(printf '%s\n' "$before") <(printf '%s\n' "$after")
    diff -u <(printf '%s\n' "$source_orgs") <(printf '%s\n' "$restored_orgs")
    diff -u <(printf '%s\n' "$source_rls") <(printf '%s\n' "$restored_rls")
    diff -u <(printf '%s\n' "$source_acl") <(printf '%s\n' "$restored_acl")
    admin -d "$database" -q < "$verification/db-backup-acl.sql"
done

external_db old_recovery_login -qc 'SET ROLE codename_recovery'
admin -d "$external" -v DBNAME="$external" -q <<'SQL'
BEGIN;
REVOKE codename_recovery FROM old_recovery_login;
REVOKE CONNECT ON DATABASE :"DBNAME" FROM old_recovery_login;
ALTER ROLE old_recovery_login NOLOGIN;
COMMIT;
REVOKE CONNECT ON DATABASE :"DBNAME" FROM external_restore_login;
GRANT CONNECT ON DATABASE :"DBNAME" TO recovery_login;
SQL
if detail=$(external_db api_login -qc 'SET ROLE codename_api' 2>&1); then
    echo '복구 잠금 전에 API 로그인이 접속했습니다.' >&2
    exit 1
fi
[[ $detail == *'permission denied for database'* ]]
external_db recovery_login -q <<'SQL'
BEGIN;
SET LOCAL ROLE codename_recovery;
SET LOCAL app.installation_id = '00000000-0000-4000-8000-000000000001';
UPDATE codename.installations SET restore_locked = true;
INSERT INTO codename.recovery_states (installation_id, cause, stage, trust_generation, floor_generation)
SELECT id, 'restore', 'awaiting-checkpoint', trust_generation, trust_generation FROM codename.installations
ON CONFLICT (installation_id) DO UPDATE SET cause = EXCLUDED.cause, stage = EXCLUDED.stage;
COMMIT;
SQL
[[ $(external_db recovery_login -Atqc "SET ROLE codename_recovery;
    SET app.installation_id='00000000-0000-4000-8000-000000000001';
    SELECT restore_locked AND EXISTS (SELECT FROM codename.recovery_states WHERE stage='awaiting-checkpoint')
    FROM codename.installations") == t ]]
admin -d "$external" -v DBNAME="$external" -q <<'SQL'
GRANT CONNECT ON DATABASE :"DBNAME" TO migrator_login, api_login, worker_login, signer_login, gateway_login, backup_login;
SQL
external_db api_login -qc 'SET ROLE codename_api'
echo '복구 로그인 CONNECT → 잠금·초기 단계 커밋 및 확인 → 다른 로그인 CONNECT'
if detail=$(external_db old_recovery_login -qc 'SET ROLE codename_recovery' 2>&1); then
    echo '구 복구 로그인으로 복원 DB에 접속했습니다.' >&2
    exit 1
fi
[[ $detail == *'not permitted to log in'* || $detail == *'permission denied for database'* ]]
external_db recovery_login -qc 'SET ROLE codename_recovery'
[[ $(admin -d "$external" -Atq <<'SQL'
WITH expected(role_name, login_name) AS (
    VALUES ('codename_migrator','migrator_login'), ('codename_api','api_login'),
        ('codename_worker','worker_login'), ('codename_signer','signer_login'),
        ('codename_gateway','gateway_login'), ('codename_recovery','recovery_login'),
        ('codename_backup','backup_login')
), actual AS (
    SELECT role.rolname::text AS role_name, login.rolname::text AS login_name
    FROM pg_auth_members m JOIN pg_roles role ON role.oid = m.roleid
    JOIN pg_roles login ON login.oid = m.member
    WHERE role.rolname IN (SELECT role_name FROM expected)
        AND login.rolcanlogin AND NOT login.rolinherit
        AND NOT m.inherit_option AND m.set_option AND NOT m.admin_option
)
SELECT NOT EXISTS (SELECT * FROM expected EXCEPT ALL SELECT * FROM actual)
    AND (SELECT count(*) FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.roleid
        WHERE r.rolname IN (SELECT role_name FROM expected)) = (SELECT count(*) FROM expected)
    AND NOT EXISTS (SELECT FROM pg_database, LATERAL aclexplode(coalesce(datacl, acldefault('d', datdba)))
        WHERE datname = current_database() AND grantee = 0 AND privilege_type = 'CONNECT');
SQL
) == t ]]
printf '덤프 복원 행 수 일치 %s표\n' "$(printf '%s\n' "$before" | wc -l)"
echo '외부 DB 복원: 실효 권한·복원 카탈로그 일치, CREATE만 받은 준비 자격과 구 로그인 거부'
