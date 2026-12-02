#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
root=$(pwd)
mode=${1:-generate}
case "$mode" in
    generate|--check) ;;
    *) echo '사용법: api/generate.sh [--check]' >&2; exit 2 ;;
esac
. ./api/tools.sh
prepare_buf
ensure_tool oapi-codegen github.com/oapi-codegen/oapi-codegen/v2/cmd/oapi-codegen github.com/oapi-codegen/oapi-codegen/v2 v2.9.0
ensure_tool protoc-gen-go google.golang.org/protobuf/cmd/protoc-gen-go google.golang.org/protobuf v1.36.12
ensure_tool protoc-gen-connect-go connectrpc.com/connect/cmd/protoc-gen-connect-go connectrpc.com/connect v1.21.1
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
mkdir -p "$stage/internal/gen/openapi/client" "$stage/internal/gen/openapi/server"
(
    cd "$stage"
    for surface in client server; do
        "$contract_tools/oapi-codegen" -config "$root/api/openapi/codegen-$surface.yaml" "$root/api/openapi/openapi.yaml"
    done
)
(
    cd api/proto
    PATH="$contract_tools:$PATH" "$contract_tools/buf" generate --output "$stage"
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
