#!/usr/bin/env bash
set -euo pipefail
directory=$(cd -- "$(dirname -- "$0")" && pwd)
exec bash "$directory/../../../../db/verification/recheck-db-dump.sh" "$@"
