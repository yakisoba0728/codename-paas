#!/bin/sh
set -eu
check_generated=true
if [ "${1:-}" = --contracts-only ]; then
    shift
    check_generated=false
fi
if [ "$#" -gt 1 ]; then
    echo '사용법: test/contract/check.sh [--contracts-only] [/경로/final/blueprint]' >&2
    exit 2
fi
source=${1:-${BLUEPRINT_DIR:-}}
if [ "${BLUEPRINT_SOURCE:-auto}" = auto ] && [ "$#" -eq 1 ]; then
    source=$(cd "$source" && pwd)
fi
cd "$(dirname "$0")/../.."
default_source="$(dirname -- "$PWD")/final/blueprint"
source=${source:-$default_source}
case "${BLUEPRINT_SOURCE:-auto}" in
    auto)
        if [ "$source" = "$default_source" ] && [ ! -e "$source" ] && [ ! -L "$source" ]; then
            source=
        fi
        ;;
    pinned) source= ;;
    *) echo 'BLUEPRINT_SOURCE에는 auto 또는 pinned를 지정하세요.' >&2; exit 2 ;;
esac

./api/blueprint-pins check "$source"
sha256sum --check <<'PINS'
d963c9dbb4d135d022fa710a4cb3d39e284ba99a03de508602c67603ea0cc145  test/contract/testdata/architecture-a9.1.md
b347530bc9305a96dc83ea814690380f318963ccafffd29bbafb0c4d799c9cb9  test/contract/testdata/prd-feature-ids.txt
16c83d96ea72efd54d26f1fec88a251f2f8888a8a0cf0b42d70d8a946d3c64a8  test/contract/testdata/remaining-contracts.md
ae2232c754e3c04d0446a7ec6456aadaec095a587241e5a8014ccd49a052b283  test/contract/testdata/architecture-error-codes.txt
PINS
go run ./tools/parity
if [ -n "$source" ]; then
    if ! go run ./tools/parity -blueprint "$source/../12-impl-blueprint.md" \
        -architecture "$source/../02-architecture.md" -prd "$source/../01-prd.md"; then
        echo 'API 문서 원천과 이관 계약이 다릅니다. 재이관 여부를 확인하세요.' >&2
        exit 3
    fi
fi
sh test/contract/compatibility.sh
if [ "$check_generated" = true ]; then
    ./api/generate.sh --check
fi
go test ./test/contract ./internal/workcodec ./internal/model ./internal/ports/... ./internal/platform/secretvalue ./internal/platform/work ./tools/parity/...
