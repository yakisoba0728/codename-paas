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
mkdir -p "$stage/internal/gen/openapi/client" "$stage/internal/gen/openapi/server" "$stage/templates"

# Keep the pinned Chi wrapper compatible with the repository's Staticcheck gate.
oapi_module=$(go version -m "$oapi" | awk '$1 == "mod" { print $2 "@" $3 }')
upstream=$(go mod download -json "$oapi_module" | python3 -c 'import json, sys; print(json.load(sys.stdin)["Dir"])')
middleware="$upstream/pkg/codegen/templates/server-middleware.tmpl"
grep -Fq 'fmt.Errorf("Header parameter' "$middleware"
sed 's/fmt.Errorf("Header parameter/fmt.Errorf("header parameter/' "$middleware" > "$stage/templates/server-middleware.tmpl"
# Decode the embedded specification on first use instead of at package init in every server role.
python3 -I tools/quality/openapi-template.py "$upstream/pkg/codegen/templates/inline.tmpl" "$stage/templates/inline.tmpl"
(
    cd "$stage"
    "$oapi" -config "$root/api/openapi/codegen-client.yaml" "$root/api/openapi/openapi.yaml"
    "$oapi" -templates "$stage/templates" -config "$root/api/openapi/codegen-server.yaml" "$root/api/openapi/openapi.yaml"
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

(
    cd internal/client/cli
    go run ./generate -output "$stage/catalog.gen.go"
)
python3 -I internal/client/mcp/generate-bindings.py --output "$stage/bindings.gen.go"
for target in internal/client/cli/catalog.gen.go internal/client/mcp/bindings.gen.go; do
    source="$stage/${target##*/}"
    if [ "$mode" = --check ]; then
        if ! cmp -- "$target" "$source"; then
            printf '재생성 결과가 현재 파일과 다릅니다. %s\n' "$target" >&2
            exit 1
        fi
    elif ! cmp -s -- "$target" "$source"; then
        mv -- "$source" "$target"
    fi
done
