#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."

if [[ -n ${DOCKER_HOST:-} || $(docker context show) != default ]]; then
    printf '%s\n' '로컬 Docker default context가 필요합니다.' >&2
    exit 2
fi

tmp=$(mktemp -d /tmp/cn-r3c-XXXXXXXX)
run_id=${tmp##*/}
label=codename.example/test-run="$run_id"
traefik=docker.io/library/traefik:v3.8.0@sha256:00c9734983e74ae35a1fc18eaee9e9da13f3dde95c4e45b3b8c3b60e0dbd2d17
busybox=docker.io/library/busybox:1.37.0@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec

cleanup() {
    local status=$? name containers networks
    trap - EXIT
    if (( status != 0 )); then
        docker logs --tail 30 "$run_id-edge" >&2 || true
    fi
    if containers=$(docker ps -aq --filter "label=$label"); then
        for name in $containers; do
            docker rm -fv "$name" >/dev/null || status=1
        done
    else
        status=1
    fi
    if networks=$(docker network ls -q --filter "label=$label"); then
        for name in $networks; do
            docker network rm "$name" >/dev/null || status=1
        done
    else
        status=1
    fi
    containers=$(docker ps -aq --filter "label=$label") || status=1
    networks=$(docker network ls -q --filter "label=$label") || status=1
    printf '정리 %s, 컨테이너=%q, 네트워크=%q\n' "$run_id" "$containers" "$networks"
    if [[ -n $containers || -n $networks ]]; then status=1; fi
    rm -rf -- "$tmp"
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

docker network create --label "$label" "$run_id" >/dev/null
mkdir -p "$tmp/routes/dynamic" "$tmp/old" "$tmp/new" "$tmp/unready"
chmod 0755 "$tmp/routes" "$tmp/routes/dynamic"
printf '%s' old > "$tmp/old/index.html"
printf '%s' new > "$tmp/new/index.html"
for backend in old new; do
    docker run -d --name "$run_id-$backend" --label "$label" --network "$run_id" \
        --mount "type=bind,src=$tmp/$backend,dst=/www,readonly" \
        "$busybox" httpd -f -p 8080 -h /www >/dev/null
done
cat > "$tmp/unready/respond" <<'EOF'
#!/bin/sh
cr=$(printf '\r')
while IFS= read -r line && [ "$line" != "$cr" ]; do
    :
done
printf 'HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'
EOF
chmod 0755 "$tmp/unready/respond"
docker run -d --name "$run_id-unready" --label "$label" --network "$run_id" \
    --mount "type=bind,src=$tmp/unready,dst=/www,readonly" \
    "$busybox" nc -lk -p 8080 -e /www/respond >/dev/null
docker run -d --name "$run_id-edge" --label "$label" --network "$run_id" \
    --publish 127.0.0.1::8000 \
    --mount "type=bind,src=$tmp/routes/dynamic,dst=/dynamic,readonly" \
    "$traefik" --entrypoints.web.address=:8000 --providers.file.directory=/dynamic \
    --providers.file.watch=true >/dev/null

backend_ip() {
    docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$run_id-$1"
}
export CN_R3C_EDGE_ROOT="$tmp/routes"
CN_R3C_EDGE_ADDRESS=$(docker port "$run_id-edge" 8000/tcp)
CN_R3C_EDGE_OLD=$(backend_ip old)
CN_R3C_EDGE_NEW=$(backend_ip new)
CN_R3C_EDGE_UNREADY=$(backend_ip unready)
export CN_R3C_EDGE_ADDRESS CN_R3C_EDGE_OLD CN_R3C_EDGE_NEW CN_R3C_EDGE_UNREADY
export CN_R3C_EDGE_OLD_ROOT="$tmp/old"

mkdir "$tmp/health"
printf '200\n' > "$tmp/health/status"
cat > "$tmp/health/respond" <<'EOF'
#!/bin/sh
cr=$(printf '\r')
while IFS= read -r line && [ "$line" != "$cr" ]; do
    :
done
read -r status < /www/status
printf 'HTTP/1.1 %s Fixture\r\nLocation: /redirected\r\nContent-Length: 6\r\nConnection: close\r\n\r\nhealth' "$status"
EOF
chmod 0755 "$tmp/health/respond"
docker run -d --name "$run_id-health" --label "$label" --network "$run_id" \
    --mount "type=bind,src=$tmp/health,dst=/www,readonly" \
    "$busybox" nc -lk -p 8080 -e /www/respond >/dev/null
CN_R3C_EDGE_HEALTH=$(backend_ip health)
export CN_R3C_EDGE_HEALTH CN_R3C_EDGE_HEALTH_STATUS="$tmp/health/status"

go test -tags=integration -race -count=1 -timeout=3m -v ./test/integration/edge
