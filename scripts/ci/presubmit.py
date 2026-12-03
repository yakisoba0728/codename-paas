"""Select presubmit jobs from the candidate diff."""
import json
import os
from pathlib import Path, PurePosixPath
import re
import runpy
import subprocess
import sys

CI = Path("scripts/ci")
change_guard = runpy.run_path("tools/quality/test-changes.py")


def git(*args):
    return subprocess.check_output(["git", *args], text=True)


def diff_base():
    raw = os.getenv("CI_BASE", "")
    if raw and not re.fullmatch(r"[0-9a-f]{40}", raw):
        raise SystemExit("검사 기준은 40자리 커밋 SHA여야 합니다.")
    if os.getenv("CI_FORCED_PUSH") == "true" and raw and raw != "0" * 40:
        if subprocess.run(["git", "cat-file", "-e", f"{raw}^{{commit}}"],
                          stderr=subprocess.DEVNULL).returncode:
            raw = ""
    return change_guard["main_base"](raw, "HEAD")


def changed_paths(base):
    return set(git("diff", "--name-only", "--no-renames", "-z", base, "HEAD", "--").split("\0")) - {""}


def select_gates(paths):
    common = {"go.mod", "go.sum", "tools/versions.lock", "tools/runner-tool-releases.lock"}
    return {
        "generated": bool(paths & common) or any(path.startswith((
            "api/", "db/", "internal/gen/", "internal/client/cli/", "internal/client/mcp/",
            "tools/parity/", "tools/quality/openapi-template.py", "test/integration/postgres/sqlc",
        )) for path in paths),
        "contracts": bool(paths & common) or any(path.startswith((
            "api/", "db/", "internal/gen/", "internal/client/", "internal/cp/rest/", "internal/workcodec/",
            "internal/model/", "internal/ports/", "test/contract/", "tools/parity/", "tools/redocly/",
        )) for path in paths),
        "postgres": bool(paths & common) or any(path.startswith((
            "db/", "internal/adapters/postgres/", "internal/testkit/", "test/integration/postgres/",
            "scripts/ci/live-labs.py", "scripts/ci/runner-labs", "scripts/ci/postgres-template",
        )) for path in paths),
    }


def select_packages(paths):
    module = subprocess.check_output(["go", "list", "-m"], text=True).strip()
    packages = subprocess.check_output(
        ["go", "list", "-find", "-f", "{{.ImportPath}}", "./..."], text=True,
    ).splitlines()
    global_change = paths.intersection({"go.mod", "go.sum"})
    # Tagged packages and reverse dependencies are covered by the integration batch.
    by_directory = {
        PurePosixPath(".") if name == module else PurePosixPath(name.removeprefix(module + "/")): name
        for name in packages
    }
    selected = set(packages) if global_change else set()
    for path in paths:
        for directory in PurePosixPath(path).parents:
            if name := by_directory.get(directory):
                selected.add(name)
                break
    smoke = {f"{module}/internal/workcodec", f"{module}/tools/quality"}
    selected.update(smoke)
    history = runpy.run_path(str(CI / "parallel.py"))
    return history["shard_packages"](selected, history["read"](CI / "package-times.json"))


def main():
    base = diff_base()
    paths = changed_paths(base)
    print(f"변경 기준 {base}, 변경 경로 {len(paths)}개", file=sys.stderr, flush=True)
    if sys.argv[1] == "changes":
        subprocess.run([sys.executable, "-I", "tools/quality/test-changes.py", base], check=True)
        gates = select_gates(paths)
        print("경로 기반 검사", gates, file=sys.stderr, flush=True)
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as stream:
            checks = [name for name in ("generated", "contracts") if gates[name]]
            print(f"base={base}", file=stream)
            print("api=" + json.dumps(checks, separators=(",", ":")), file=stream)
            print(f"postgres={str(gates['postgres']).lower()}", file=stream)
        return
    packages = select_packages(paths)[int(sys.argv[1])]
    print("race·vet 대상", *packages, sep="\n", file=sys.stderr, flush=True)
    if packages:
        subprocess.run(["go", "test", "-race", "-vet=all", "-count=1", "-json", *packages], check=True)


if __name__ == "__main__":
    main()
