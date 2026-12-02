#!/bin/sh
set -eu
mode=sync
if [ "${1:-}" = --check ]; then
    mode=check
    shift
fi
if [ "$#" -ne 1 ]; then
    echo '사용법: api/sync.sh [--check] /경로/final/blueprint' >&2
    exit 2
fi
source=$(cd "$1" && pwd)
cd "$(dirname "$0")/.."
fixtures=test/contract/testdata
vectors=verification/agent-preimages.json
if [ "$mode" = check ]; then
    cmp "$source/openapi.yaml" api/openapi/openapi.yaml
    diff -r "$source/proto" api/proto
    cmp "$source/$vectors" "$fixtures/agent-preimages.json"
    exit
fi

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
cp -R "$source/proto" "$stage/"
for file in openapi.yaml oapi-server.yml oapi-client.yml redocly.yml .redocly.lint-ignore.yaml oasdiff-severity.txt; do
    cp "$source/$file" "$stage/"
done
cp "$source/$vectors" "$stage/agent-preimages.json"
test -s "$stage/proto/buf.yaml"
test -s "$stage/proto/buf.gen.yaml"
go run ./tools/parity -openapi "$stage/openapi.yaml" -blueprint "$source/../12-impl-blueprint.md" -snapshot > "$stage/catalog.json"

for file in openapi.yaml redocly.yml .redocly.lint-ignore.yaml oasdiff-severity.txt; do
    if ! cmp -s "$stage/$file" "api/openapi/$file"; then
        cp "$stage/$file" "api/openapi/$file"
    fi
done
for surface in client server; do
    if ! cmp -s "$stage/oapi-$surface.yml" "api/openapi/codegen-$surface.yaml"; then
        cp "$stage/oapi-$surface.yml" "api/openapi/codegen-$surface.yaml"
    fi
done
for file in agent-preimages.json catalog.json; do
    if ! cmp -s "$stage/$file" "$fixtures/$file"; then
        cp "$stage/$file" "$fixtures/$file"
    fi
done
if ! diff -qr "$stage/proto" api/proto >/dev/null 2>&1; then
    rm -rf api/proto
    mv "$stage/proto" api/proto
fi
./api/generate.sh
./test/contract/check.sh "$source"
