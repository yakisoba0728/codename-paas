#!/usr/bin/env bash
set -euo pipefail
umask 022

if [[ $# != 1 || ! $1 =~ ^[a-f0-9]{64}$ ]]; then
    printf '%s\n' '승격할 서버 바이너리의 SHA-256이 필요합니다.' >&2
    exit 2
fi
exec /usr/local/bin/codename-server upgrade --check --sha256 "$1"
