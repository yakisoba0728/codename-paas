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
inline="$upstream/pkg/codegen/templates/inline.tmpl"
grep -Fxq 'var rawSpec = decodeSpecCached()' "$inline"
sed -e 's/^var rawSpec = decodeSpecCached()$/var rawSpec = sync.OnceValues(decodeSpec)/' \
    -e '/^\/\/ a naive cache of the decoded OpenAPI spec$/,/^}$/d' \
    -e 's/cached at package init time/cached on first use/' "$inline" > "$stage/templates/inline.tmpl"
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
