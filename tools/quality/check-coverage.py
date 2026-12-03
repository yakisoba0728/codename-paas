"""Enforce the 80% statement threshold per introduced core package."""

from collections import defaultdict
from pathlib import Path
import re
import sys


CORE = (
    "domain/identity", "domain/policy", "domain/audit", "cp/rest/middleware",
    "adapters/postgres", "domain/trust", "domain/operations", "adapters/queue",
    "adapters/pki", "adapters/signing", "agent/session", "agent/executor",
    "agent/journal", "transport/agentwire", "cp/gateway", "cp/signer", "domain/inventory",
    "domain/placement", "domain/releases", "domain/plans", "domain/supply",
    "domain/routing", "adapters/docker", "adapters/kubernetes", "adapters/traefik",
    "adapters/buildkit", "domain/secrets", "domain/providers", "domain/recovery",
    "domain/observability", "adapters/secrets", "adapters/cloudflare",
    "adapters/tailscale", "adapters/backup", "transport/egress", "agent/spool",
    "client/rest", "client/mcp", "client/cli/approval", "client/cli/credentials",
    "client/cli/install", "platform/update", "cp/local/upgrade",
)
PREFIX = "github.com/codename-dev/codename/"
GENERATED = re.compile(r"^// Code generated .* DO NOT EDIT\.\r?$", re.MULTILINE)


def main(profile, required):
    totals = defaultdict(int)
    covered = defaultdict(int)
    generated = {}
    with profile.open() as entries:
        if entries.readline().strip() != "mode: atomic":
            raise SystemExit("atomic 커버리지 프로파일이 필요합니다.")
        for entry in entries:
            scope, statements, hits = entry.split()
            name = scope.rsplit(":", 1)[0].removeprefix(PREFIX)
            folder = str(Path(name).parent)
            if not any(folder == f"internal/{p}" or folder.startswith(f"internal/{p}/") for p in CORE):
                continue
            if name not in generated:
                generated[name] = bool(GENERATED.search(Path(name).read_text()))
            if generated[name]:
                continue
            totals[folder] += int(statements)
            if int(hits):
                covered[folder] += int(statements)

    missing = set(required) - {folder for folder, total in totals.items() if total}
    if missing:
        print(f"필수 커버리지 패키지 누락: {', '.join(sorted(missing))}", file=sys.stderr)
    failed = bool(missing)
    for folder, total in sorted(totals.items()):
        if total and (not required or folder in required):
            print(f"{folder} {covered[folder] / total:.1%}")
            failed |= covered[folder] * 5 < total * 4
    if not totals:
        print("도입된 핵심 커버리지 패키지가 없습니다.")
    return int(failed)


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1]), sys.argv[2:]))
