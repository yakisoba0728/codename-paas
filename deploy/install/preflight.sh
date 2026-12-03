#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
make ci-preflight
python3 -I scripts/ci/live-labs.py --preflight postgres dind k3s
