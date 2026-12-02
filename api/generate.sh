#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
root=$(pwd)
mode=${1:-generate}
case "$mode" in
    generate|--check) ;;
    *) echo '사용법: api/generate.sh [--check]' >&2; exit 2 ;;
esac
install=./scripts/ci/install-tool
buf=$("$install" buf)
oapi=$("$install" oapi-codegen)
protoc_go=$("$install" protoc-gen-go)
protoc_connect=$("$install" protoc-gen-connect-go)

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
mkdir -p "$stage/internal/gen/openapi/client" "$stage/internal/gen/openapi/server"
(
    cd "$stage"
    for surface in client server; do
        "$oapi" -config "$root/api/openapi/codegen-$surface.yaml" "$root/api/openapi/openapi.yaml"
    done
)
(
    cd api/proto
    PATH="$(dirname "$protoc_go"):$(dirname "$protoc_connect"):$PATH" "$buf" generate --output "$stage"
)
go run ./tools/parity/genfallback "$stage/internal/gen/openapi/server"
for subtree in openapi agent; do
    source="$stage/internal/gen/$subtree"
    target="internal/gen/$subtree"
    if [ "$mode" = --check ]; then
        diff -qr "$target" "$source"
    elif ! diff -qr "$target" "$source" >/dev/null 2>&1; then
        rm -rf "$target"
        mv "$source" "$target"
    fi
done
