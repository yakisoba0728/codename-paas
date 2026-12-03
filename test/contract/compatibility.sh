#!/bin/sh
set -eu
umask 022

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
        --stability-level alpha --fail-on ERR --severity-levels "$stage/severity.txt" \
        --err-ignore api/openapi/oasdiff-alpha-exceptions.txt
    if [ "$base" != "$frozen" ]; then
        "$buf" breaking api/proto --against ".git#ref=$base,subdir=api/proto"
    fi
}

compare "$frozen"
if [ -n "${CI_BASE:-}" ] && [ "$CI_BASE" != "$frozen" ]; then
    compare "$CI_BASE"
fi

redocly=$(awk -F '|' '$1 == "reference" && $2 == "redocly" { print $3 }' tools/versions.lock)
install -m 0600 tools/redocly/package.json tools/redocly/package-lock.json "$stage"
node -e '
    const lock = require(process.argv[1]);
    const cli = lock.packages["node_modules/@redocly/cli"];
    if (!cli || cli.version !== process.argv[2] || !cli.integrity ||
        Object.entries(lock.packages).some(([path, pkg]) => path && !pkg.integrity)) process.exit(1);
' "$stage/package-lock.json" "$redocly"
npm ci --prefix "$stage" --ignore-scripts --no-audit --no-fund
(
    cd api/openapi
    "$stage/node_modules/.bin/redocly" lint --config redocly.yml openapi.yaml
)
