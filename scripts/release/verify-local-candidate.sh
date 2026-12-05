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

special_file=$(find . ! -type d ! -type f -printf x -quit)
if [[ -n $special_file || ! -f SHA256SUMS || ! -f SHA256SUMS.sigstore.json ]]; then
    printf '%s\n' '후보 번들의 파일 형식 또는 서명 파일을 확인하세요.' >&2
    exit 1
fi

"$cosign" verify-blob --key "$public_key" --bundle SHA256SUMS.sigstore.json \
    --insecure-ignore-tlog SHA256SUMS
if ! find . -type f ! -path ./SHA256SUMS ! -path ./SHA256SUMS.sigstore.json -printf '%P\0' |
    LC_ALL=C sort -z | xargs -0 -r sha256sum -- | cmp -s SHA256SUMS -; then
    printf '%s\n' '후보 번들의 파일 목록 또는 체크섬이 서명된 매니페스트와 다릅니다.' >&2
    exit 1
fi
[[ $(<SOURCE_COMMIT) == "$expected" && $(uname -s)/$(uname -m) == Linux/x86_64 ]]
