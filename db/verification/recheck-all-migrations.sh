#!/usr/bin/env bash
set -euo pipefail

blueprint=$(cd -- "${1:?final/blueprint 경로를 지정하세요.}" && pwd)
ref=$(git rev-parse --verify "${2:-HEAD}^{commit}")
goose_bin=${CN_TEST_GOOSE:-$(command -v goose)}
goose_bin=$(readlink -f "${goose_bin:?CN_TEST_GOOSE 또는 PATH에 goose 바이너리가 필요합니다.}")
test -x "$goose_bin"
export LC_ALL=C
umask 022

scratch=$(mktemp -d)
name="cn-c3-db-${scratch##*.}"
cleanup() {
    local status=$?
    if [[ -s "$scratch/cid" ]]; then
        docker stop "$(cat "$scratch/cid")" >/dev/null || status=1
    fi
    rm -rf -- "$scratch"
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

mkdir "$scratch/fresh" "$scratch/migrated"
git archive "$ref" go.mod go.sum db/migrations db/roles.sql db/database-access.sql db/new-install-schemas.sql db/river-access.sql |
    tar -xf - -C "$scratch/migrated"
river=$(
    cd "$scratch/migrated"
    export GOWORK=off
    module=github.com/riverqueue/river/riverdriver/riverpgxv5
    go mod download "$module"
    go list -m -f '{{.Dir}}' "$module"
)
test -d "$river/migration/main"
mapfile -t versions < <(cd "$scratch/migrated/db/migrations"; for path in [0-9]*_*.sql; do
    version=${path%%_*}
    printf '%d\n' "$((10#$version))"
done)
[[ ${versions[0]} == 1 ]]
printf '%s\n' "${versions[@]}" > "$scratch/expected"
printf '전체 이관 비교 %s · 0001–%04d · %d개\n' "$ref" "${versions[-1]}" "${#versions[@]}"

# Include each approved schema block only when its migration is in this candidate.
has_migration() {
    compgen -G "$scratch/migrated/db/migrations/[0-9]*_$1.sql" >/dev/null
}
adoption=0
renewal=0
user_deletion_review=0
deferred_trigger=0
journal_proof=0
route_history=0
if has_migration transition_adoptions; then adoption=1; fi
if has_migration agent_renewal_replay; then renewal=1; fi
if has_migration scope_user_deletion_review; then user_deletion_review=1; fi
if has_migration deferred_github_triggers; then deferred_trigger=1; fi
if has_migration agent_journal_proof; then journal_proof=1; fi
if has_migration signing_route_history; then route_history=1; fi
awk -v adoption="$adoption" -v renewal="$renewal" -v user_deletion_review="$user_deletion_review" \
    -v deferred_trigger="$deferred_trigger" -v journal_proof="$journal_proof" -v route_history="$route_history" '
    /^-- 0152 · S-3 / { adoption_section++; omit = !adoption }
    /^-- 0153 · D-054 / { renewal_section++; omit = !renewal }
    /^-- 0154 · S-2b / { review_section++; omit = !user_deletion_review }
    /^-- 0155 · D-056 / { deferred_section++; omit = !deferred_trigger }
    /^-- 0156 · D-055 / { journal_section++; omit = !journal_proof }
    /^-- 0157 · D-029 / { route_history_section++; omit = !route_history }
    /^-- [+]goose Down$/ { down++; omit = 0 }
    !omit
    END { if (adoption_section != 1 || renewal_section != 1 || review_section != 1 || deferred_section != 1 || journal_section != 1 ||
        route_history_section != 1 || down != 1) exit 1 }
' "$blueprint/schema/0001_init.sql" > "$scratch/fresh/0001_init.sql"

image=postgres@sha256:64c8b0d31e4ab6ea665e8426ea406a94bf52de3c05b3a4a8bf713704eefa9328
docker run --detach --rm --network none --name "$name" --cidfile "$scratch/cid" \
    -e POSTGRES_HOST_AUTH_METHOD=trust "$image" >/dev/null
for ((attempt=0; attempt<45; attempt++)); do
    if docker exec "$name" pg_isready -q -h 127.0.0.1 -U postgres; then
        break
    fi
    sleep 1
done
db() { docker exec -i "$name" psql -Xq -v ON_ERROR_STOP=1 -U postgres "$@"; }

db -d postgres -Atc 'SELECT version()'
db -d postgres -c 'CREATE ROLE migrator_login LOGIN NOINHERIT'
docker cp "$goose_bin" "$name:/tmp/goose"
docker cp "$scratch/fresh" "$name:/tmp/fresh"
docker cp "$scratch/migrated/db/migrations" "$name:/tmp/migrated"

prepare() {
    local database=$1 schema=$2
    docker exec "$name" createdb -U postgres "$database"
    for phase in roles database-access new-install-schemas; do
        db -d "$database" -v DBNAME="$database" < "$schema/$phase.sql"
    done
    db -d "$database" -v DBNAME="$database" <<'SQL'
GRANT codename_migrator TO migrator_login WITH INHERIT FALSE, SET TRUE, ADMIN FALSE;
GRANT CONNECT ON DATABASE :"DBNAME" TO migrator_login;
SQL
    for migration in "$river"/migration/main/*.up.sql; do
        {
            printf 'SET ROLE codename_migrator; SET search_path TO pg_catalog,codename_queue;\n'
            sed 's|/\* TEMPLATE: schema \*/|codename_queue.|g' "$migration"
        } | db -d "$database"
    done
}

apply() {
    local database=$1 mode=$2 schema=$3
    local dsn="host=/var/run/postgresql user=migrator_login dbname=$database sslmode=disable options='-c role=codename_migrator'"
    docker exec "$name" /tmp/goose -dir "/tmp/$mode" -table codename_migrations.goose_db_version postgres "$dsn" up
    { printf 'SET ROLE codename_migrator;\n'; cat "$schema/river-access.sql"; } |
        db -d "$database" -v INSTALLATION_ID=00000000-0000-4000-8000-000000000001
}

prepare codename_fresh "$blueprint/schema"
prepare codename_migrated "$scratch/migrated/db"
apply codename_fresh fresh "$blueprint/schema"
apply codename_migrated migrated "$scratch/migrated/db"
db -d codename_migrated -Atc \
    'SELECT version_id FROM codename_migrations.goose_db_version WHERE is_applied AND version_id > 0 ORDER BY version_id' > "$scratch/applied"
diff -u --label '커밋의 이관' --label '적용된 이관' "$scratch/expected" "$scratch/applied"

checks=(db-upgrade-catalog db-registry db-equivalence-extra)
for check in "${checks[@]}"; do
    sql="$blueprint/verification/$check.sql"
    if [[ $check == db-equivalence-extra ]]; then
        sql=db/verification/$check.sql
    fi
    for mode in fresh migrated; do
        db -d "codename_$mode" -At < "$sql" | sort > "$scratch/$check.$mode"
    done
done
status=0
for check in "${checks[@]}"; do
    diff -u --label "청사진/$check" --label "전체 이관/$check" \
        "$scratch/$check.fresh" "$scratch/$check.migrated" || status=1
done
if (( status != 0 )); then
    printf '전체 이관이 적용됐으며 청사진과 카탈로그 차이가 있습니다.\n' >&2
    exit "$status"
fi
printf '전체 이관 동등성 통과 %s\n' "$ref"
