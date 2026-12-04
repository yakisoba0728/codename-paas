#!/bin/sh
set -eu
check_generated=true
if [ "${1:-}" = --contracts-only ]; then
    shift
    check_generated=false
fi
source=
if [ "$#" -eq 1 ]; then
    source=$(cd "$1" && pwd)
elif [ "$#" -ne 0 ]; then
    echo '사용법: test/contract/check.sh [--contracts-only] [/경로/final/blueprint]' >&2
    exit 2
fi
cd "$(dirname "$0")/../.."

./api/blueprint-pins check "$source"
sh test/contract/compatibility.sh

if [ -n "$source" ]; then
    awk '/^#### A\.9\.1 / { section = 1 } /^#### A\.9\.2 / { exit }
        section { if (have) print previous; previous = $0; have = 1 }
        END { if (previous != "") print previous }' \
        "$source/../02-architecture.md" | cmp - test/contract/testdata/architecture-a9.1.md
    go run ./tools/parity -blueprint "$source/../12-impl-blueprint.md" \
        -architecture "$source/../02-architecture.md" -prd "$source/../01-prd.md"
else
    sha256sum --check <<'PINS'
981666c9e564c5f37fc63b89948a2db2e2c1dde534ab9eb4ee66953fba86ed00  test/contract/testdata/architecture-a9.1.md
b347530bc9305a96dc83ea814690380f318963ccafffd29bbafb0c4d799c9cb9  test/contract/testdata/prd-feature-ids.txt
16c83d96ea72efd54d26f1fec88a251f2f8888a8a0cf0b42d70d8a946d3c64a8  test/contract/testdata/remaining-contracts.md
ae2232c754e3c04d0446a7ec6456aadaec095a587241e5a8014ccd49a052b283  test/contract/testdata/architecture-error-codes.txt
PINS
    go run ./tools/parity
fi
if [ "$check_generated" = true ]; then
    ./api/generate.sh --check
fi
go test ./test/contract ./internal/workcodec ./internal/model ./internal/ports/... ./internal/platform/secretvalue ./internal/platform/work ./tools/parity/...
