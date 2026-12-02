#!/bin/sh
set -eu
source=
if [ "$#" -eq 1 ]; then
    source=$(cd "$1" && pwd)
elif [ "$#" -ne 0 ]; then
    echo '사용법: test/contract/check.sh [/경로/final/blueprint]' >&2
    exit 2
fi
cd "$(dirname "$0")/../.."

if [ -n "$source" ]; then
    ./api/sync.sh --check "$source"
    go run ./tools/parity -blueprint "$source/../12-impl-blueprint.md"
else
    go run ./tools/parity
fi
buf=$(./scripts/ci/install-tool buf)
baseline=${CODENAME_BUF_BASELINE:-test/contract/testdata/agent-v1.binpb}
"$buf" lint api/proto
"$buf" breaking api/proto --against "$baseline"
./api/generate.sh --check
go test ./test/contract ./internal/workcodec ./internal/model ./internal/ports/... ./internal/platform/secretvalue ./internal/platform/work ./tools/parity/...
