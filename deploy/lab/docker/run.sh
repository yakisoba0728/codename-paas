#!/usr/bin/env bash
set -Eeuo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../.."
root=$(mktemp -d /tmp/cn-r3a-XXXXXXXX)
run="cn-r3a-${root##*-}"
run=${run,,}
owner="codename.example/test-run=$run"
docker=(docker --host unix:///var/run/docker.sock)
busybox=docker.io/library/busybox@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec
dind=docker.io/library/docker@sha256:788c403e819858c41171119a6fa32ac79431d3ea5b50596a9712a5a7db5a1679
repo="example.invalid/$run"
test_pid=

cleanup() {
    local rc=$? failed=0 obj ids
    trap - EXIT
    trap '' INT TERM HUP
    if [[ -n $test_pid ]]; then
        kill -TERM "$test_pid" 2>/dev/null || true
        wait "$test_pid" 2>/dev/null || true
    fi
    ids=$("${docker[@]}" ps -aq --no-trunc --filter "label=$owner") || failed=1
    for obj in $ids; do
        if (( rc )); then
            "${docker[@]}" logs --tail 10 "$obj" >&2 || true
        fi
        "${docker[@]}" rm -fv "$obj" >/dev/null || failed=1
    done
    ids=$("${docker[@]}" network ls -q --no-trunc --filter "label=$owner") || failed=1
    for obj in $ids; do
        "${docker[@]}" network rm "$obj" >/dev/null || failed=1
    done
    ids=$("${docker[@]}" volume ls -q --filter "label=$owner") || failed=1
    for obj in $ids; do
        "${docker[@]}" volume rm "$obj" >/dev/null || failed=1
    done
    if "${docker[@]}" image inspect "$repo:fixture" >/dev/null 2>&1; then
        "${docker[@]}" image rm "$repo:fixture" >/dev/null || failed=1
    fi
    rm -rf -- "$root"
    if (( failed )); then
        printf '랩 자원 정리 실패 (%s)\n' "$owner" >&2
        exit 1
    fi
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

go test -c -race -o "$root/docker.test" ./test/integration/docker

for image in "$busybox" "$dind"; do
    "${docker[@]}" image inspect "$image" >/dev/null || "${docker[@]}" pull "$image"
done

mkdir -p -- "$root/data"
printf 'cn-r3a-ready\n' > "$root/data/index.html"
fixture=$("${docker[@]}" create --name "$run-fixture" --label "$owner" "$busybox")
tar --owner=65532 --group=65532 -C "$root" -cf - data | "${docker[@]}" cp -a - "$fixture:/"
"${docker[@]}" commit --change 'CMD ["/bin/httpd","-f","-p","8080","-h","/data"]' "$fixture" "$repo:fixture" >/dev/null
"${docker[@]}" image save --output "$root/fixture.tar" "$repo:fixture"
digest=$(tar -xOf "$root/fixture.tar" index.json | python3 -c 'import json, sys; print(json.load(sys.stdin)["manifests"][0]["digest"])')

gid=$(id -g)
for i in 0 1 2; do
    mkdir -- "$root/$i"
    net=$("${docker[@]}" network create --internal --label "$owner" "$run-net-$i")
    vol=$("${docker[@]}" volume create --label "$owner" "$run-data-$i")
    node=$("${docker[@]}" create --name "$run-dind-$i" --label "$owner" --network "$net" --privileged \
        --mount "type=bind,src=$root/$i,dst=/lab" --mount "type=volume,src=$vol,dst=/var/lib/docker" \
        -e DOCKER_TLS_CERTDIR= "$dind" dockerd --group "$gid" --host=unix:///lab/docker.sock)
    "${docker[@]}" start "$node" >/dev/null
done

for i in 0 1 2; do
    endpoint="unix://$root/$i/docker.sock"
    deadline=$((SECONDS + 60))
    until docker --host "$endpoint" info --format '{{.ServerVersion}}' >/dev/null 2>&1; do
        if (( SECONDS >= deadline )); then
            printf 'DinD 노드 %s 시작 시간 초과\n' "$i" >&2
            exit 1
        fi
        sleep 0.25
    done
    docker --host "$endpoint" image load --input "$root/fixture.tar" >/dev/null
    docker --host "$endpoint" image inspect "$repo@$digest" --format '{{json .RepoDigests}}'
done

CN_R3A_DOCKER_ROOT="$root" CN_R3A_DOCKER_IMAGE="$repo@$digest" "$root/docker.test" -test.v -test.timeout=3m &
test_pid=$!
wait "$test_pid"
test_pid=
