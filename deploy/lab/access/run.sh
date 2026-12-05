#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."

if [[ -n ${DOCKER_HOST:-} || $(docker context show) != default ]]; then
    printf '%s\n' '로컬 Docker default context가 필요합니다.' >&2
    exit 2
fi

tmp=$(mktemp -d /tmp/cn-r5b-XXXXXXXX)
export CN_R5B_RUN_ID=${tmp##*/} CN_R5B_CERTS="$tmp"
export TESTCONTAINERS_RYUK_DISABLED=true
export CN_R5B_TRAEFIK
CN_R5B_TRAEFIK=$(awk -F '|' '$1 == "image" && $2 == "traefik" {print $3 "@" $4}' tools/versions.lock)

export CN_R5B_PEBBLE CN_R5B_CHALLENGE_DNS
CN_R5B_PEBBLE=$(awk -F '|' '$1 == "image" && $2 == "pebble" {print $3 "@" $4}' tools/versions.lock)
CN_R5B_CHALLENGE_DNS=$(awk -F '|' '$1 == "image" && $2 == "pebble-challtestsrv" {print $3 "@" $4}' tools/versions.lock)

cleanup() {
    local status=$? containers networks
    trap - EXIT
    local filter=label=codename.example/test-run="$CN_R5B_RUN_ID"
    containers=$(docker ps -aq --filter "$filter") || status=1
    networks=$(docker network ls -q --filter "$filter") || status=1
    if [[ -n $containers || -n $networks ]]; then
        status=1
        for id in $containers; do docker rm -fv "$id" >/dev/null || true; done
        for id in $networks; do docker network rm "$id" >/dev/null || true; done
    fi
    containers=$(docker ps -aq --filter "$filter") || status=1
    networks=$(docker network ls -q --filter "$filter") || status=1
    printf '정리 %s, 컨테이너=%q, 네트워크=%q\n' "$CN_R5B_RUN_ID" "$containers" "$networks"
    if [[ -n $containers || -n $networks ]]; then status=1; fi
    rm -rf -- "$tmp"
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

umask 077
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -days 1     -subj /CN=cn-r5b-test-ca -addext basicConstraints=critical,CA:TRUE     -addext keyUsage=critical,keyCertSign -keyout "$tmp/ca.key" -out "$tmp/ca.pem"
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc     -subj /CN=app.r5b.test -keyout "$tmp/server.key" -out "$tmp/server.csr"
cat > "$tmp/server.ext" <<'EXT'
basicConstraints=critical,CA:FALSE
extendedKeyUsage=serverAuth
subjectAltName=DNS:app.r5b.test,DNS:manage.r5b.ts.net,DNS:pebble,DNS:pebble.r5b.test
EXT
openssl x509 -req -days 1 -in "$tmp/server.csr" -CA "$tmp/ca.pem" -CAkey "$tmp/ca.key"     -extfile "$tmp/server.ext" -out "$tmp/server.pem"
rm -f -- "$tmp/ca.key" "$tmp/server.csr" "$tmp/server.ext" "$tmp/ca.srl"

export CN_R5B_AGENT_BINARY="$tmp/codename-agent"
CGO_ENABLED=0 go build -o "$CN_R5B_AGENT_BINARY" ./cmd/codename-agent

# The RC ledger runs the candidate's prebuilt routing test binary under test2json (test/security/rc/evidence.py).
if [[ -n ${CN_R5B_PREBUILT_TEST:-} ]]; then
    (cd test/integration/routing && go tool test2json -t -p github.com/codename-dev/codename/test/integration/routing \
        "$CN_R5B_PREBUILT_TEST" -test.v=test2json -test.count=1 -test.timeout=12m "$@")
else
    go test -tags=integration -race -count=1 -timeout=12m -v "$@" ./test/integration/routing
fi
