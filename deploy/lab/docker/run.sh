#!/usr/bin/env bash
set -Eeuo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../.."
scratch=$(mktemp -d /tmp/cn-r3a-run-XXXXXXXX)
trap 'rm -rf -- "$scratch"' EXIT
test_pid=

stop_test() {
    local status=$1
    trap '' INT TERM HUP
    if [[ -n $test_pid ]]; then
        kill -TERM "$test_pid" 2>/dev/null || true
        wait "$test_pid" || true
    fi
    exit "$status"
}
trap 'stop_test 130' INT
trap 'stop_test 143' TERM
trap 'stop_test 129' HUP

go test -c -p 8 -race -tags=integration -o "$scratch/docker.test" ./test/integration/docker
TESTCONTAINERS_RYUK_DISABLED=true CODENAME_TEST_DIND=1 \
    "$scratch/docker.test" -test.v -test.timeout=5m &
test_pid=$!
wait "$test_pid"
