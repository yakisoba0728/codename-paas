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
cd "$(dirname "$0")"
test -s "$source/openapi.yaml"
test -s "$source/proto/buf.yaml"
test -s "$source/proto/buf.gen.yaml"
if [ "$mode" = sync ]; then
    stage=$(mktemp -d)
    trap 'rm -rf "$stage"' EXIT
    cp "$source/openapi.yaml" "$stage/"
    cp -R "$source/proto" "$stage/"
    mkdir -p openapi
    cp "$stage/openapi.yaml" openapi/openapi.yaml
    if ! diff -qr "$stage/proto" proto >/dev/null 2>&1; then
        rm -rf proto
        mv "$stage/proto" proto
    fi
fi
cmp "$source/openapi.yaml" openapi/openapi.yaml
diff -r "$source/proto" proto
