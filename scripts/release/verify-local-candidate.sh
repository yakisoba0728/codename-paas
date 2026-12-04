#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 4 || ! $2 =~ ^[a-f0-9]{40}$ ]]; then
    printf '%s\n' '사용법: verify-local-candidate.sh DIRECTORY SHA COSIGN PUBLIC_KEY' >&2
    exit 2
fi
candidate=$(realpath -- "$1")
expected=$2
cosign=$(realpath -- "$3")
public_key=$(realpath -- "$4")
cd -- "$candidate"

"$cosign" verify-blob --key "$public_key" --bundle SHA256SUMS.sigstore.json \
    --insecure-ignore-tlog SHA256SUMS
sha256sum --strict --check SHA256SUMS
[[ $(<SOURCE_COMMIT) == "$expected" && $(uname -s)/$(uname -m) == Linux/x86_64 ]]
