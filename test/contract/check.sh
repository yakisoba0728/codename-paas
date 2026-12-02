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

sh test/contract/compatibility.sh

if [ -n "$source" ]; then
    ./api/sync.sh --check "$source"
    go run ./tools/parity -blueprint "$source/../12-impl-blueprint.md" \
        -architecture "$source/../02-architecture.md" -prd "$source/../01-prd.md"
else
    sha256sum --check --status <<'PINS'
613d4cb337fd76b10f21e302fc2624f0fc7e75add648d61f7f46609ea9922119  test/contract/testdata/architecture-a9.1.md
c0b0e5d6b09897099df7ef09b33be3ca1a1dc6b650416baf6f98b9bbcd6071d0  test/contract/testdata/prd-feature-ids.txt
PINS
    go run ./tools/parity
fi
./api/generate.sh --check
go test ./test/contract ./internal/workcodec ./internal/model ./internal/ports/... ./internal/platform/secretvalue ./internal/platform/work ./tools/parity/...
