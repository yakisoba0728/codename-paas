"""Validate the full import graph of each deployable binary."""

import json
import subprocess
import sys


MODULE = "github.com/codename-dev/codename"
COMMON = ("internal/testkit", "test", "tools")
PROVIDER_SDKS = ("github.com/cloudflare/cloudflare-go", "tailscale.com")
RUNTIME_SDKS = (
    "github.com/docker/docker", "github.com/docker/cli", "github.com/moby/moby", "k8s.io", "sigs.k8s.io/gateway-api",
)
FORBIDDEN = {
    "codename-server": (
        "internal/agent", "internal/client", "internal/gen/openapi/client",
        "internal/adapters/docker", "internal/adapters/cloudflared", "internal/adapters/kubernetes",
        "internal/adapters/swarm", "internal/adapters/traefik",
        "internal/adapters/buildkit", "modernc.org/sqlite", *RUNTIME_SDKS,
    ),
    "codename-agent": (
        "internal/cp", "internal/client", "internal/domain", "internal/model",
        "internal/adapters/postgres", "internal/adapters/queue",
        "internal/adapters/cloudflare", "internal/adapters/tailscale",
        "internal/adapters/github", "internal/adapters/registry",
        "internal/adapters/secrets", "internal/adapters/backup",
        "internal/gen/openapi", "internal/gen/sql", "github.com/jackc/pgx",
        "github.com/riverqueue", "github.com/aws",
    ),
    "codename": (
        "internal/cp", "internal/agent", "internal/domain", "internal/adapters",
        "internal/model", "internal/ports", "internal/workcodec",
        "internal/transport/agentwire", "internal/transport/cpipc",
        "internal/gen/openapi/server", "internal/gen/agent", "internal/gen/sql",
        "github.com/jackc/pgx", "github.com/riverqueue", "modernc.org/sqlite",
        *RUNTIME_SDKS,
    ),
}


def matches(path, prefixes):
    return any(path == prefix or path.startswith(prefix + "/") for prefix in prefixes)


def objects(stream):
    decoder = json.JSONDecoder()
    line_start = 0
    while line_start < len(stream):
        if stream[line_start].isspace():
            line_start += 1
            continue
        item, line_start = decoder.raw_decode(stream, line_start)
        yield item


def violations(binary):
    stream = subprocess.check_output(["go", "list", "-deps", "-json", f"./cmd/{binary}"], text=True)
    for item in objects(stream):
        path = item["ImportPath"]
        relative = path.removeprefix(MODULE + "/")
        if (
            matches(relative, (*COMMON, *FORBIDDEN[binary], *PROVIDER_SDKS))
            or relative.startswith("github.com/cloudflare/cloudflare-go-")
            or (binary == "codename-agent" and relative == "internal/ports")
        ):
            yield path


def main():
    failure = False
    for binary in FORBIDDEN:
        for path in sorted(violations(binary)):
            print(f"{binary}: 금지된 전이 의존 {path}", file=sys.stderr)
            failure = True
    return int(failure)


if __name__ == "__main__":
    sys.exit(main())
