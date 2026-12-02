#!/bin/sh
set -eu

frozen=afa43f7b154eeb24c0c9c5b1665578f8365cfc82
spec=api/openapi/openapi.yaml
descriptor=test/contract/testdata/agent-v1.binpb
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT

oasdiff=$(./scripts/ci/install-tool oasdiff)
buf=$(./scripts/ci/install-tool buf)
git show "$frozen:api/openapi/oasdiff-severity.txt" > "$stage/severity.txt"
git show "$frozen:$descriptor" > "$stage/agent-v1.binpb"
"$buf" lint api/proto
"$buf" breaking api/proto --against "$stage/agent-v1.binpb"

compare() {
    base=$(git rev-parse --verify --end-of-options "$1^{commit}")
    git show "$base:$spec" > "$stage/openapi.yaml"
    "$oasdiff" breaking "$stage/openapi.yaml" "$spec" --allow-external-refs=false \
        --stability-level alpha --fail-on ERR --severity-levels "$stage/severity.txt"
    if [ "$base" != "$frozen" ]; then
        "$buf" breaking api/proto --against ".git#ref=$base,subdir=api/proto"
    fi
}

compare "$frozen"
if [ -n "${CI_BASE:-}" ] && [ "$CI_BASE" != "$frozen" ]; then
    compare "$CI_BASE"
fi

redocly=$(awk -F '|' '$1 == "reference" && $2 == "redocly" { print $3 }' tools/versions.lock)
test -n "$redocly"
(
    cd api/openapi
    npx --yes --package "@redocly/cli@$redocly" -- redocly lint --config redocly.yml openapi.yaml
)
