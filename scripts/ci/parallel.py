"""Plan, run and verify CI jobs shared by GNU Make and GitHub Actions."""
import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import signal
import subprocess
import sys
import time

MANIFEST = Path("scripts/ci/jobs.json")
SUITES = Path("scripts/ci/round-suites.json")
QUALITY = Path("tools/quality")
TIMES = Path("scripts/ci/package-times.json")
MODULE = "github.com/codename-dev/codename"
BINARIES = ("codename-server", "codename-agent", "codename")
K3S = "test/integration/kubernetes"


def command(*args, env=None, stdout=None):
    return subprocess.run(args, env=env, stdout=stdout, check=True, text=True)


def output(*args):
    return subprocess.check_output(args, text=True).strip()


def read(path):
    return json.loads(Path(path).read_text())


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(value, indent=2) + "\n")
    temporary.replace(path)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def definitions(profile, round_number):
    jobs = read(MANIFEST)
    if profile == "batch":
        jobs = [job for job in jobs if job["id"] not in ("vuln", "sbom")]
    if profile != "pr":
        for suite in read(SUITES):
            if profile == "batch" and not suite.get("batch"):
                continue
            if profile != "batch" and suite["ir"] > round_number:
                continue
            path = suite["path"]
            name = f"ir{suite['ir']}-{Path(path).name}"
            labs = suite["labs"]
            jobs.append({
                "id": name, "class": "lab" if labs else "plain",
                "lab": "host" if "k3s" in labs else "docker" if labs else "",
                "suite": path,
                "suite_ir": suite["ir"],
                "timeout": suite.get("job_timeout", 20),
                "files": ([f"{name}-host.lab.json", "k3s-runtime-host-coverage.out", "k3s.lab.json", "round-suites.json"]
                          if path == K3S else ["round-suites.json"]),
            })
    if profile == "rc" and round_number >= 6:
        jobs.append({
            "id": "ir6-e2e-roles", "class": "lab", "lab": "isolated", "timeout": 90,
            "gates": ["test-e2e-roles"], "files": ["e2e-results.json", "scenario-status.tsv"],
            "role_gate": runpy.run_path("test/e2e/scenarios.py")["ROLE_GATE"],
        })
    ids = [job["id"] for job in jobs]
    if len(set(ids)) != len(ids):
        raise RuntimeError("CI 잡 ID가 중복됩니다.")
    return jobs


def shard_packages(packages, history, count=2):
    groups = [[] for _ in range(count)]
    totals = [0] * count
    weights = {}
    for package in packages:
        samples = sorted(history.get(package, []))
        weights[package] = samples[(3 * len(samples) - 1) // 4] if samples else 1000
    for package in sorted(weights, key=lambda name: (-weights[name], name)):
        target = min(range(len(groups)), key=lambda index: (totals[index], len(groups[index])))
        groups[target].append(package)
        totals[target] += weights[package]
    return groups


MATRICES = ("plain", "lab", "isolated", "binaries")


def matrix(job):
    """Name the workflow matrix that starts a job, or None for jobs started on their own."""
    if job.get("after") or job["id"] == "build-boot":
        return None
    if job["class"] == "plain":
        return "plain"
    # Disposable k3s jobs wait for the run's one verified image archive set; binary consumers wait for build-boot.
    if job.get("binaries"):
        return "binaries"
    return "isolated" if job.get("lab") == "isolated" or job.get("suite") == "test/e2e" else "lab"


def identify(plan):
    return hashlib.sha256(json.dumps(plan, sort_keys=True).encode()).hexdigest()


def plan(args):
    command("scripts/ci/check", "ci-preflight")
    base = runpy.run_path(str(QUALITY / "test-changes.py"))["main_base"](args.base, "HEAD")
    command(sys.executable, "-I", QUALITY / "test-changes.py", base)
    definitions_for_run = definitions(args.profile, args.ir)
    os.environ.update(GOWORK="off", GOTOOLCHAIN="local")
    packages = output("go", "list", "-mod=readonly", "./...").splitlines()
    previous = read(args.history) if args.history and args.history.is_file() else read(TIMES)
    shards = shard_packages(packages, previous, sum("shard" in job for job in definitions_for_run))
    if not all(shards):
        raise RuntimeError("모든 race 샤드에 배정할 Go 패키지가 필요합니다.")
    value = {
        "commit": output("git", "rev-parse", "HEAD"),
        "toolchain": output("scripts/ci/go-toolchain"),
        "locks": digest(Path("tools/versions.lock")),
        "definition": digest(MANIFEST),
        "profile": args.profile, "ir": args.ir, "base": base,
        "jobs": definitions_for_run, "shards": shards, "history": previous,
    }
    write(args.root / "plan.json", value)
    if target := os.environ.get("GITHUB_OUTPUT"):
        with open(target, "a", encoding="utf-8") as stream:
            for role in MATRICES:
                rows = [
                    {"id": job["id"], "lab": job.get("lab", ""), "node": job.get("node", False)}
                    | ({"timeout": job.get("timeout", 20)} if job["class"] == "lab" else {})
                    for job in definitions_for_run if matrix(job) == role
                ]
                stream.write(f"{role}={json.dumps({'include': rows}, separators=(',', ':'))}\n")


def dependencies(description):
    return [*description.get("after", ()), *(["build-boot"] if description.get("binaries") else [])]


@contextmanager
def slot(root, role, use_local_slots):
    if not use_local_slots:
        yield
        return
    limit = 1 if role == "lab" else 3
    while True:
        for index in range(limit):
            with (root / f".{role}-{index}.lock").open("a") as lease:
                try:
                    fcntl.flock(lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    continue
                yield
                return
        time.sleep(0.1)


def binaries_manifest(directory):
    return {binary: digest(directory / binary) for binary in BINARIES}


def verified_binaries(root):
    """Return build-boot's binaries after matching them to the digests build-boot recorded for this plan."""
    source = root / "jobs" / "build-boot"
    manifest = source / "binaries.sha256"
    if binaries_manifest(source / "bin") != read(manifest):
        raise RuntimeError("build-boot 바이너리 digest 불일치")
    return source / "bin", manifest


def perform(root, evidence, description, reference):
    env = {
        **os.environ, "CI_JOB_EVIDENCE_DIR": str(evidence),
        "CI_BASE": reference["base"], "GOWORK": "off", "GOTOOLCHAIN": "local",
        "GOFLAGS": "-mod=readonly",
    }
    if part := description.get("r2_part"):
        env["CN_R2_PART"] = part
    if description.get("binaries"):
        # The stack harness checks each copied binary against the same manifest before it runs it.
        directory, manifest = verified_binaries(root)
        env |= {"CN_TEST_VM_BINARY_DIR": str(directory), "CN_TEST_VM_BINARY_SHA256": str(manifest)}
    if "shard" in description:
        with (evidence / "unit.test.jsonl").open("w") as events:
            command("go", "test", "-race", "-count=1", "-p", "2", "-parallel", "2", "-json",
                    "-covermode=atomic", "-coverpkg=./...", f"-coverprofile={evidence / 'unit-coverage.out'}",
                    *reference["shards"][description["shard"]], env=env, stdout=events)
    elif profile := description.get("k3s"):
        command("make", "--no-print-directory", "ci-k3s-profile", env=env | {"CI_K3S_PROFILE": profile})
    elif "product" in description:
        command(sys.executable, "-I", "scripts/ci/round-suites.py", "--product", evidence, description["id"], env=env)
    elif suite := description.get("suite"):
        if suite == K3S:
            command("make", "--no-print-directory", "ci-k3s-profile", env=env | {"CI_K3S_PROFILE": "host"})
        else:
            command(sys.executable, "-I", "scripts/ci/round-suites.py", evidence,
                    str(max(reference["ir"], description["suite_ir"])), suite,
                    env=env | {"CI_PROFILE": "protected"})
    elif description["id"] == "sbom":
        directory, _ = verified_binaries(root)
        command("scripts/ci/check", "sbom", env=env | {"CI_BIN_DIR": str(directory)})
    else:
        command("scripts/ci/check", *description["gates"], env=env)
        if description["id"] == "build-boot":
            directory = evidence / "bin"
            directory.mkdir()
            for binary in BINARIES:
                shutil.copy2(Path("bin") / binary, directory / binary)
            write(evidence / "binaries.sha256", binaries_manifest(directory))


def job(args):
    root = args.root.resolve()
    reference = read(root / "plan.json")
    description = next(item for item in reference["jobs"] if item["id"] == args.job)
    evidence = root / "jobs" / args.job
    evidence.mkdir(parents=True, exist_ok=True)
    status = "failed"
    started = time.monotonic()
    try:
        if reference["commit"] != output("git", "rev-parse", "HEAD"):
            raise RuntimeError("CI 계획의 커밋이 실행 커밋과 다릅니다.")
        if reference["toolchain"] != output("go", "env", "GOVERSION") or reference["locks"] != digest(Path("tools/versions.lock")):
            raise RuntimeError("CI 계획의 툴체인 또는 도구 핀 불일치")
        for dependency in dependencies(description):
            result = read(root / "jobs" / dependency / "result.json")
            if result.get("status") != "passed" or result.get("plan") != identify(reference):
                raise RuntimeError(f"필수 선행 잡 실패 또는 증거 불일치: {dependency}")
        with slot(root, description["class"], args.local):
            perform(root, evidence, description, reference)
        for name in description.get("files", ()):
            path = evidence / name
            if not path.is_file() or not path.stat().st_size:
                raise RuntimeError(f"필수 증거 누락: {name}")
        status = "passed"
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as error:
        print(f"{args.job}: {error}", file=sys.stderr)
    finally:
        write(evidence / "result.json", {
            "job": args.job, "plan": identify(reference), "commit": reference["commit"],
            "status": status, "duration_ms": round((time.monotonic() - started) * 1000),
        })
    return 0 if args.local else int(status != "passed")


def combine_coverage(destination, units, live):
    blocks = {}
    for path in [*units, *live]:
        with path.open() as lines:
            if lines.readline().strip() != "mode: atomic":
                raise RuntimeError(f"atomic 커버리지 모드 불일치: {path}")
            for line in lines:
                block, statements, hits = line.split()
                if path in units and block.startswith(MODULE + "/internal/adapters/postgres/"):
                    continue
                statements, hits = int(statements), int(hits)
                previous_statements, previous_hits = blocks.get(block, (statements, 0))
                if previous_statements != statements:
                    raise RuntimeError(f"커버리지 블록 문장 수 불일치: {block}")
                blocks[block] = (statements, previous_hits + hits)
    if not blocks:
        raise RuntimeError("커버리지 블록이 없습니다.")
    destination.write_text("mode: atomic\n" + "".join(
        f"{block} {statements} {hits}\n" for block, (statements, hits) in sorted(blocks.items())
    ))


def verify_postgres_coverage(reference, results, destination):
    profiles = [results[job["id"]] / name for job in reference["jobs"] for name in job.get("files", ())
                if name.startswith("postgres-") and name.endswith("-coverage.out")]
    coverage = destination / "postgres-coverage.out"
    combine_coverage(coverage, [], profiles)
    command(sys.executable, "-I", QUALITY / "check-coverage.py", coverage)
    command(sys.executable, "-I", QUALITY / "check-coverage.py", coverage,
            "internal/adapters/postgres", "internal/cp/gateway", "internal/cp/signer")
    return coverage


def verify_r2_agent_coverage(reference, results, destination):
    """Merge the R2 parts' agent process profiles and require a hit in every instrumented agent package."""
    parts = [results[job["id"]] for job in reference["jobs"] if job.get("r2_part")]
    if not parts:
        raise RuntimeError("R2 단계 묶음 잡이 없습니다.")
    packages = {(part / "r2-agent-packages.txt").read_text() for part in parts}
    if len(packages) != 1:
        raise RuntimeError("R2 단계 묶음의 에이전트 계측 패키지가 서로 다릅니다.")
    expected = set(packages.pop().split())
    coverage = destination / "r2-agent-coverage.out"
    combine_coverage(coverage, [], [part / "r2-agent-coverage.out" for part in parts])
    hit = set()
    for line in coverage.read_text().splitlines()[1:]:
        block, _, hits = line.split()
        if int(hits):
            hit.add(block.rpartition(":")[0].rpartition("/")[0])
    if not expected or expected - hit:
        raise RuntimeError(f"R2 프로세스 커버리지 미수집: {sorted(expected - hit)}")
    return coverage


def verify_units(reference, results, destination):
    history = reference["history"]
    with (destination / "unit.test.jsonl").open("w") as combined:
        for index, expected in enumerate(reference["shards"]):
            root = results[f"unit-race-{index}"]
            seen = {}
            with (root / "unit.test.jsonl").open() as stream:
                for line in stream:
                    combined.write(line)
                    event = json.loads(line)
                    action = event.get("Action")
                    if "Test" not in event and action in ("pass", "skip", "fail"):
                        package = event["Package"]
                        if package in seen or action == "fail":
                            raise RuntimeError(f"race 샤드 중복 또는 실패: {package}")
                        seen[package] = round(event.get("Elapsed", 0) * 1000)
            if seen.keys() != set(expected):
                raise RuntimeError(f"race 샤드 {index} 패키지 증거 불일치: {sorted(set(expected) ^ seen.keys())}")
            for package, elapsed in seen.items():
                history[package] = ([*history.get(package, []), max(1, elapsed)])[-12:]
    write(destination / "package-times.json", history)
    command(sys.executable, "-I", QUALITY / "check-test-counts.py", QUALITY / "test-counts.json",
            destination / "unit.test.jsonl")
    units = [results[f"unit-race-{index}"] / "unit-coverage.out" for index in range(len(reference["shards"]))]
    live = [verify_postgres_coverage(reference, results, destination),
            verify_r2_agent_coverage(reference, results, destination),
            results["product-runbuild"] / "product-runbuild-coverage.out",
            results["postgres-routing"] / "routing-core-coverage.out",
            results["postgres-queue"] / "queue-core-coverage.out"]
    live.extend(results[job] / f"{job}-coverage.out" for job in ("docker-conformance", "docker-rollout"))
    live.extend(results[f"k3s-{profile}"] / f"k3s-runtime-{profile}-coverage.out"
                for profile in ("gateway", "ingress"))
    if "ir3-kubernetes" in results:
        live.append(results["ir3-kubernetes"] / "k3s-runtime-host-coverage.out")
    coverage = destination / "coverage.out"
    combine_coverage(coverage, units, live)
    command(sys.executable, "-I", QUALITY / "check-coverage.py", coverage)
    if reference["profile"] != "pr" and reference["ir"] >= 3:
        command(sys.executable, "-I", QUALITY / "check-coverage.py", coverage,
                "internal/adapters/docker", "internal/adapters/kubernetes",
                "internal/adapters/traefik", "internal/domain/inventory")


def aggregate(args):
    reference = read(args.root / "plan.json")
    expected = {item["id"]: item for item in reference["jobs"]}
    if reference["jobs"] != definitions(reference["profile"], reference["ir"]):
        raise RuntimeError("CI 계획의 잡 목록이 저장소의 정의와 다릅니다.")
    if reference["commit"] != output("git", "rev-parse", "HEAD") or reference["definition"] != digest(MANIFEST):
        raise RuntimeError("CI 계획의 소스 또는 정의 불일치")
    found = (args.artifacts.glob("ci-job-*/result.json") if args.artifacts
             else (args.root / "jobs").glob("*/result.json"))
    results = {}
    summary = []
    identity = identify(reference)
    run_id = os.environ.get("GITHUB_RUN_ID")
    artifact_suffix = f"-{run_id}" if run_id else ""
    for path in found:
        result = read(path)
        name = result["job"]
        expected_directory = f"ci-job-{name}{artifact_suffix}" if args.artifacts else name
        if (path.parent.name != expected_directory or name not in expected or name in results or result["plan"] != identity
                or result["commit"] != reference["commit"]):
            raise RuntimeError(f"잡 증거 중복 또는 불일치: {name}")
        results[name] = path.parent
        summary.append(result)
    destination = args.root / "aggregate"
    write(destination / "results.json", {"jobs": sorted(summary, key=lambda item: item["job"])})
    missing = set(expected) - results.keys()
    failed = [item["job"] for item in summary if item["status"] != "passed"]
    if missing or failed:
        raise RuntimeError(f"필수 잡 누락 {sorted(missing)}, 실패 {sorted(failed)}")
    for name, directory in results.items():
        for filename in expected[name].get("files", ()):
            if not (directory / filename).is_file() or not (directory / filename).stat().st_size:
                raise RuntimeError(f"필수 잡 산출물 누락: {name}/{filename}")
    verify_units(reference, results, destination)
    lines = ["| 잡 | 게이트 실행 (초) |", "| --- | ---: |"]
    for result in sorted(summary, key=lambda item: item["job"]):
        lines.append(f"| {result['job']} | {result['duration_ms'] / 1000:.3f} |")
    report = "\n".join(lines) + "\n"
    print(report, end="")
    if target := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(target, "a", encoding="utf-8") as stream:
            stream.write(report)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("plan", "list", "job", "aggregate"):
        sub = commands.add_parser(name)
        sub.add_argument("--root", type=Path, default=Path("dist/parallel"))
        if name in ("plan", "list"):
            sub.add_argument("--ir", type=int, required=True, choices=range(7))
            sub.add_argument("--profile", choices=("pr", "batch", "round", "nightly", "rc"), required=True)
        if name == "plan":
            sub.add_argument("--base", default="")
            sub.add_argument("--history", type=Path)
        if name == "job":
            sub.add_argument("job")
            sub.add_argument("--local", action="store_true")
        if name == "aggregate":
            sub.add_argument("--artifacts", type=Path)
    args = parser.parse_args()
    if args.command == "list":
        jobs = definitions(args.profile, args.ir)
        first_lab = next(item for item in jobs if item["class"] == "lab")
        for item in [first_lab, *(entry for entry in jobs if entry["class"] == "plain"),
                     *(entry for entry in jobs if entry["class"] == "lab" and entry != first_lab)]:
            print(item["id"])
        return 0
    return {"plan": plan, "job": job, "aggregate": aggregate}[args.command](args)


if __name__ == "__main__":
    os.umask(0o022)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    try:
        sys.exit(main())
    except (OSError, RuntimeError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
