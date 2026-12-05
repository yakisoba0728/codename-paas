"""Run cumulative integration suites and archive scoped Linux resource measurements."""

from contextlib import contextmanager, nullcontext
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import uuid


# Isolated mode omits the script directory, even for checked-in siblings.
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))

from host_k3s_lock import host_lock
from lab_resources import KUBECONFIG, pins, preflight, residue, sample_docker, temporary_bytes

TOGGLES = {
    "postgres": "CODENAME_TEST_POSTGRES",
    "s3": "CODENAME_TEST_S3",
    "registry": "CODENAME_TEST_PRIVATE_REGISTRY",
    "dind": "CODENAME_TEST_DIND",
    "k3s": "CODENAME_TEST_K3S",
    "buildkit": "CODENAME_TEST_BUILDKIT",
}
IMAGES = {
    "postgres": ("postgres",),
    "s3": ("minio",),
    "registry": ("registry",),
    "dind": ("docker", "busybox"),
    "k3s": (),
    "isolated-k3s": ("k3s", "traefik", "busybox", "cert-manager-controller",
                     "cert-manager-webhook", "cert-manager-cainjector", "cert-manager-startupapicheck"),
    "docker": ("traefik", "busybox"),
    "uid-probe": ("postgres",),
    "buildkit": ("buildkit", "busybox", "docker", "registry"),
    "runbuild-dind": ("docker", "buildkit", "registry", "postgres", "k3s"),
}
GO_TEST = ("go", "test", "-tags=integration", "-race", "-count=1", "-json")
ERRORS = (RuntimeError, OSError, subprocess.SubprocessError, ValueError, KeyError)


def passed_tests(log, events, package, required, profiles=(), profile_required=None, isolated_gateway=False):
    passed = set()
    completed = set()
    started = set()
    skipped = set()
    failed = set()
    seen_profiles = []
    profile_passes = {}
    smoke_passed = False
    with log.open() as source, events.open("w") as destination:
        for line in source:
            if profiles and line.startswith("프로필="):
                profile = line.split(maxsplit=1)[0].removeprefix("프로필=")
                seen_profiles.append(profile)
                profile_passes[profile] = set()
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(event, dict) or "Action" not in event:
                continue
            destination.write(line)
            action = event["Action"]
            name = event.get("Package", "")
            test = event.get("Test")
            if action == "start":
                started.add(name)
            if action == "skip":
                skipped.add(f"{name}:{test or '<package>'}")
            if action in ("fail", "build-fail"):
                failed.add(f"{name}:{test or '<package>'}")
            if action == "pass" and test is None:
                completed.add(name)
            if action == "pass" and test == "TestK3s_NamespaceBoundary" and name == go_package("internal/testkit"):
                smoke_passed = True
            if action == "pass" and test and package == name:
                passed.add(test)
                if seen_profiles:
                    profile_passes[seen_profiles[-1]].add(test)
    extra = profile_required or {}
    missing_by_profile = {name: sorted(set(required).union(extra.get(name, ())) - tests)
                          for name, tests in profile_passes.items()}
    if tuple(seen_profiles) != profiles or any(missing_by_profile.values()):
        raise RuntimeError(f"k3s 프로필 시험 증거 누락: 필요 {list(profiles)}, 관측 {seen_profiles}, "
                           f"필수 시험 누락 {missing_by_profile}")
    if isolated_gateway and not smoke_passed:
        raise RuntimeError("일회용 Gateway의 제한 자격 스모크 증거 누락")
    missing = set(required) - passed
    incomplete = started - completed
    if package is not None and package not in completed:
        incomplete.add(package)
    if not passed or missing or skipped or failed or incomplete:
        raise RuntimeError(f"필수 시험 미통과 {sorted(missing)}, 건너뛴 시험 {sorted(skipped)}, "
                           f"실패 {sorted(failed)}, 완료 증거 없는 패키지 {sorted(incomplete)}, 합격 시험 {len(passed)}")
    return sorted(passed)


def execute(evidence, name, command, package, labs=(), required=(), container_count=None, extra_env=None,
            verify_evidence=None, profiles=(), profile_manages_lock=False, profile_required=None):
    lock = pins()
    gate = "cn-ci-" + uuid.uuid4().hex
    report = {"run": gate, "labs": list(labs), "status": "failed"}
    images = dict.fromkeys(image for lab in labs for image in IMAGES[lab])
    report["images"] = ["@".join(lock["image", image][:2]) for image in images]
    env = {**os.environ, **dict.fromkeys(TOGGLES.values(), "0"),
           "TESTCONTAINERS_RYUK_DISABLED": "true", "CODENAME_IR0_GATE_ID": gate,
           **(extra_env or {})}
    if "k3s" in labs:
        env["KUBECONFIG"] = KUBECONFIG
    for lab in labs:
        if lab in TOGGLES:
            env[TOGGLES[lab]] = "1"
    sample_labs = {"postgres": "postgres", "dind": "dind", "runbuild-dind": "dind"}
    docker_labs = tuple(sample_labs[lab] for lab in labs if lab in sample_labs) if verify_evidence is None else ()
    label = f"codename.example/ir0-gate={gate}"
    log = evidence / f"{name}.log"
    events = evidence / f"{name}.test.jsonl"
    usage = evidence / f"{name}.process-usage.json"
    report_file = evidence / f"{name}.lab.json"
    started = time.monotonic()
    peers = {}
    previous = {}
    report["test_temp_disk_sampled_peak_bytes"] = 0
    runtime_versions = {}
    isolated_gateway = "isolated-k3s" in labs and profiles == ("gateway",)
    try:
        for lab in labs:
            runtime = "k3s" if lab == "k3s" else "docker"
            if runtime not in runtime_versions:
                runtime_versions[runtime] = preflight(runtime, lock)
        # Go appends test names to TMPDIR, including for Unix sockets with a 108-byte path limit.
        # The dedicated profile launcher takes its own lock and may provision prerequisites.
        shared = host_lock(gate) if "k3s" in labs and not profile_manages_lock and verify_evidence is None else nullcontext()
        with shared, log.open("w") as output_log, tempfile.TemporaryDirectory(prefix="cn-ci-", dir="/tmp") as scratch:
            env["TMPDIR"] = scratch
            timed = [
                "/usr/bin/time", "-o", str(usage), "-f",
                '{"process_max_rss_kib": %M, "user_cpu_seconds": %U, "system_cpu_seconds": %S, "file_system_outputs": %O}',
                *command,
            ]
            with subprocess.Popen(timed, stdout=output_log, stderr=subprocess.STDOUT, env=env,
                                  start_new_session=True) as proc:
                try:
                    while proc.poll() is None:
                        report["test_temp_disk_sampled_peak_bytes"] = max(
                            report["test_temp_disk_sampled_peak_bytes"], temporary_bytes(scratch)
                        )
                        if docker_labs:
                            try:
                                sample_docker(label, docker_labs, peers, previous)
                            except (OSError, subprocess.SubprocessError, ValueError, KeyError) as err:
                                # Let the fixture's cleanup finish even if sampling fails.
                                report["sampling_error"] = str(err)
                        time.sleep(0.5)
                finally:
                    if proc.poll() is None:
                        os.killpg(proc.pid, signal.SIGTERM)
                        try:
                            proc.wait(timeout=100)
                        except subprocess.TimeoutExpired:
                            os.killpg(proc.pid, signal.SIGKILL)
            if not proc.returncode:
                report.update(json.loads(usage.read_text().splitlines()[-1]))
            report["exit_code"] = proc.returncode
            if proc.returncode:
                # Save Go events before temporary-directory cleanup can fail.
                if package is not None:
                    try:
                        passed_tests(log, events, package, required, profiles, profile_required, isolated_gateway)
                    except RuntimeError as err:
                        report["test_error"] = str(err)
                raise RuntimeError(f"시험 종료 코드 {proc.returncode} ({log})")
            if package is not None:
                report["passed_tests"] = passed_tests(log, events, package, required, profiles, profile_required, isolated_gateway)
        if profiles:
            report["profiles"] = list(profiles)
        if verify_evidence is not None:
            report["e2e_evidence"] = str(verify_evidence())
        if "sampling_error" in report:
            raise RuntimeError(report["sampling_error"])
        if docker_labs and (not peers or (container_count is not None and len(peers) != container_count)):
            raise RuntimeError("컨테이너 자원 계측 누락")
        if any(not all(peak[metric] for metric in ("anonymous_rss_bytes", "cpu_usec", "volume_bytes"))
               for peak in peers.values()):
            raise RuntimeError("컨테이너 자원 계측값 없음")
        report["status"] = "passed"
    except ERRORS as err:
        report["error"] = str(err)
    finally:
        report["elapsed_seconds"] = round(time.monotonic() - started, 3)
        report["runtime_versions"] = runtime_versions
        report["container_sampled_peaks"] = peers
        for lab in ("docker" if docker_labs else None, "k3s" if "k3s" in labs and verify_evidence is None else None):
            if lab is None:
                continue
            try:
                remaining = residue(lab, label)
                report.setdefault("remaining", {}).update(remaining)
                if any(remaining.values()):
                    raise RuntimeError(f"시험 자원 잔여 {remaining}")
            except ERRORS as err:
                report["status"] = "failed"
                report["cleanup_error"] = str(err)
        report_file.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
        print(f"{name}: {report['status']} ({report_file})", flush=True)
    if report["status"] != "passed":
        print(f"{name}: {' / '.join(report[key] for key in ('error', 'cleanup_error') if key in report)}",
              file=sys.stderr, flush=True)
    return report["status"] == "passed"


def go_package(path):
    return "github.com/codename-dev/codename/" + path


@contextmanager
def postgres_fixture(evidence, name):
    subprocess.run([sys.executable, "-I", "tools/quality/executable-paths.py", ".", evidence], check=True)
    goose = subprocess.check_output(
        ["./scripts/ci/install-tool", "goose"], text=True).strip()
    with tempfile.TemporaryDirectory(prefix=f"{name}-", dir=evidence) as directory:
        adapter = Path(directory) / "postgres.test"
        api = Path(directory) / "codename-server"
        local_goose = Path(directory) / "goose"
        shutil.copyfile(goose, local_goose)
        local_goose.chmod(0o700)
        subprocess.run(["go", "test", "-race", "-covermode=atomic", "-c", "-o", adapter,
                        "./internal/adapters/postgres"], check=True)
        subprocess.run(["go", "build", "-o", api, "./cmd/codename-server"], check=True)
        adapter.chmod(0o700)
        api.chmod(0o700)
        yield {"CN_TEST_GOOSE": str(local_goose.resolve()), "CN_TEST_PG_ADAPTER_BINARY": str(adapter.resolve()),
               "CN_TEST_API_BINARY": str(api.resolve()),
               "CN_TEST_PG_COVERPROFILE": str((evidence / f"{name}-coverage.out").resolve())}


@contextmanager
def runtime_agent():
    with tempfile.TemporaryDirectory(prefix="cn-runtime-agent-") as directory:
        binary = Path(directory) / "codename-agent"
        subprocess.run(["go", "build", "-o", binary, "./cmd/codename-agent"],
                       env=os.environ | {"CGO_ENABLED": "0"}, check=True, timeout=420)
        yield str(binary)


@contextmanager
def docker_fixtures():
    with runtime_agent() as binary, tempfile.TemporaryDirectory(prefix="cn-dind-images-") as directory:
        subprocess.run(["./scripts/ci/prepare-runner", "dind-images", directory], check=True, timeout=180)
        yield {"CN_TEST_UPLINK_AGENT": binary, "CN_TEST_DIND_IMAGE_DIR": directory}


def run_suite(evidence, name, suite):
    path = suite["path"]
    labs = suite["labs"]
    runner = suite.get("runner", "go")
    selection = suite.get("tests", [])
    required = [*suite.get("required", ()), *selection]
    timeout = suite.get("timeout", "7m")
    command = [*GO_TEST, f"-timeout={timeout}", f"./{path}"]
    if selection:
        command.insert(-1, "-run=" + product_selection(selection))
    if children := suite.get("children"):
        # The parent launches these helpers with its own arguments and observes the process crash.
        command.insert(-1, "-skip=" + product_selection(children))
    if runner == "postgres":
        with postgres_fixture(evidence, name) as env:
            return execute(evidence, name, ["scripts/ci/postgres-template", *command], go_package(path), labs, required,
                           extra_env=env)
    if runner == "backup":
        with tempfile.TemporaryDirectory(prefix="cn-backup-tools-") as scratch:
            checkpoint = Path(scratch) / "checkpoint.test"
            subprocess.run(["go", "test", "-race", "-c", "-o", checkpoint, "./internal/cp/local/recovery"], check=True)
            return execute(evidence, name, command, go_package(path), labs, required,
                           extra_env={"CN_TEST_CHECKPOINT_CREDENTIAL_BINARY": str(checkpoint)})
    if runner == "cosign":
        cosign = subprocess.check_output(["./scripts/ci/install-tool", "cosign"], text=True).strip()
        return execute(evidence, name, command, go_package(path), labs, required,
                       extra_env={"CODENAME_TEST_COSIGN": cosign})

    if path == "test/integration/docker":
        with docker_fixtures() as env:
            return execute(evidence, name, command, go_package(path), labs, required, extra_env=env)
    if runner in ("go", "roles"):
        result = execute(evidence, name, command, go_package(path), labs, required)
        if runner == "roles":
            uids = execute(evidence, f"{name}-uids", [sys.executable, "-I", f"{path}/uid_boundaries.py"],
                           None, ("uid-probe",))
            return result and uids
        return result

    if runner == "e2e":
        return e2e_suite(evidence, name, suite)
    flags = os.environ.get("GOFLAGS", "") + " -json"
    env = {"GOFLAGS": flags.strip()}
    if runner == "providers":
        return execute(evidence, name, ["make", "test-providers"], go_package(path), labs,
                       required, extra_env={"CI_PROVIDER_TEST_JSON": "1"})
    if runner == "mixed":
        return execute(evidence, name, ["./test/integration/kubernetes/run.sh", "host"], go_package(path), labs,
                       required, extra_env=env | {"CODENAME_TEST_MIXED": "1"}, profile_manages_lock=True)
    if runner == "k3s":
        selected = os.environ.get("CN_CI_K3S_PROFILE") or None
        if selected not in (None, "gateway", "ingress", "host"):
            raise ValueError(f"지원하지 않는 k3s 프로필 {selected}")
        if selected == "host" and os.environ.get("CI_PROFILE") != "protected":
            raise RuntimeError("호스트 k3s는 CI_PROFILE=protected에서 실행하세요.")
        results = []
        for profile in (selected,) if selected else ("gateway", "ingress"):
            host = profile == "host"
            args = ["host"] if host else ["isolated", profile]
            required_by_profile = dict(suite.get("profile_required", {}))
            if profile == "gateway":
                extra = suite.get("isolated_profile_required", {}).get(profile, [])
                required_by_profile[profile] = required_by_profile.get(profile, []) + extra
            results.append(execute(
                evidence, f"{name}-{profile}", [f"./{path}/run.sh", *args], go_package(path),
                ("k3s",) if host else ("isolated-k3s",), required,
                extra_env=env | {"R3B_COVERPROFILE": str((evidence / f"k3s-runtime-{profile}-coverage.out").resolve())}
                | ({"R3B_NODE_LABEL_LAB": "1"} if profile == "gateway" else {}),
                profile_required=required_by_profile,
                profiles=("gateway" if host else profile,), profile_manages_lock=True,
            ))
        return all(results)
    scripts = {"edge": "./deploy/lab/edge/run.sh", "routing": "./deploy/lab/access/run.sh"}
    return execute(evidence, name, [scripts[runner]], go_package(path), labs, required, extra_env=env)


def product_selection(required):
    return "^(" + "|".join(re.escape(test) for test in required) + ")$"


def product_test(path, selection, tags="integration", profile=None, packages=("./internal/adapters/postgres",), *, timeout="12m"):
    coverage = ["-covermode=atomic", f"-coverpkg={','.join(packages)}", f"-coverprofile={profile}"] if profile else []
    return ["go", "test", f"-tags={tags}", "-race", "-count=1", "-json",
            f"-timeout={timeout}", "-p=2", "-run", selection, *coverage, f"./{path}"]


def product_advisories(evidence, name, path, tags, required, labs, env=None, profile=None, *, timeout="12m"):
    package = go_package(path)
    ledger = json.loads(Path("test/security/rc/cases.json").read_text())
    cells = [cell["test"] for entries in ledger.values() for cell in entries
             if cell["package"] == package and cell.get("tags") == tags.split(",")
             and cell.get("test", "").partition("/")[0] in required]
    if not cells:
        raise RuntimeError(f"RC 원장에 {name} 셀이 없습니다.")
    command = product_test(path, product_selection(required), tags, profile, timeout=timeout)
    return execute(evidence, name, command, package, labs, required + cells, extra_env=env)


def product_cp(evidence, name, suite):
    profile = (evidence / "postgres-cp-coverage.out").resolve()
    return product_advisories(evidence, name, suite["path"], "e2e,integration",
                              suite["required"], suite["labs"], profile=profile)


def product_e2e(evidence, name, suite, scratch):
    if os.geteuid() == 0:
        raise RuntimeError("출시 스택 시험은 비루트 러너가 필요합니다.")
    goose = subprocess.check_output(["./scripts/ci/install-tool", "goose"], text=True).strip()
    source = scratch / "goose"
    shutil.copyfile(goose, source)
    source.chmod(0o700)
    env = {"CN_TEST_GOOSE": str(source)}
    if "TestStackEnrollsABuilder" in suite["required"]:
        images = scratch / "images"
        # The builder's startup check requires both pinned images on its dedicated engine.
        subprocess.run(["./scripts/ci/prepare-runner", "dind-images", images, "docker", "buildkit"], check=True, timeout=300)
        env["CN_TEST_DIND_BUILDER_IMAGE_DIR"] = str(images)
    # CI runs the harness's stack tests, the runtime advisory cells and the deploy cells as separate jobs; a suite with
    # both runtime and deploy tests runs them in order on one runner.
    runtime = deploy = True
    if required := suite["required"]:
        if suite.get("ledger_cells", True):
            # The runtime binary includes several complete stacks and the backup rehearsal.
            runtime = product_advisories(evidence, name, suite["path"], "integration", required, suite["labs"],
                                         env=env, timeout="18m")
        else:
            runtime = execute(evidence, name, product_test(suite["path"], product_selection(required)),
                              go_package(suite["path"]), suite["labs"], required, extra_env=env)
    if deploy_required := suite.get("deploy_required"):
        deploy = product_advisories(evidence, f"{name}-deploy" if required else name, suite["path"],
                                    "deploy,integration", deploy_required, [*suite["labs"], "registry"], env=env)
    if not required and not deploy_required:
        raise RuntimeError(f"{name}: 실행할 출시 스택 시험이 없습니다.")
    return runtime and deploy


def run_product(evidence, name):
    jobs = json.loads(Path("scripts/ci/jobs.json").read_text())
    suite = next(job["product"] for job in jobs if job["id"] == name)
    path = suite["path"]
    package = go_package(path)
    required = list(suite["required"])
    selection = product_selection(required)
    cover = suite.get("cover")
    profile = (evidence / f"{name}-coverage.out").resolve() if cover else None
    command = product_test(path, selection, profile=profile, packages=cover)
    env = dict(suite.get("env", {}))
    profiles = ()
    runner = suite.get("runner")
    postgres_profile = suite.get("postgres_process_coverage")
    if runner == "e2e-cp":
        return product_cp(evidence, name, suite)
    if runner == "dind-agent":
        with docker_fixtures() as fixtures:
            return execute(evidence, name, command, package, suite["labs"], required,
                           extra_env=env | fixtures)
    with tempfile.TemporaryDirectory(prefix="cn-product-") as scratch:
        if postgres_profile:
            counters = Path(scratch) / "coverage"
            counters.mkdir()
            counters.chmod(0o770)
            env["CN_TEST_R2_COVERAGE_DIR"] = str(counters)
        if runner == "k3s":
            # Match profile.sh and the subprocess builds made by the product fixtures.
            compile_started = time.monotonic()
            subprocess.run(["go", "test", "-tags=integration", "-p=2", "-c",
                            "-o", scratch, f"./{path}", "./internal/testkit"], check=True)
            static_env = os.environ | {"CGO_ENABLED": "0"}
            subprocess.run(["go", "build", "-p=2", "-o", scratch, "./cmd/codename-server", "./cmd/codename-agent"],
                           env=static_env, check=True)
            subprocess.run(["go", "test", "-p=2", "-c", "-o", Path(scratch) / "signer-probe.test", "./internal/transport/cpipc"],
                           env=static_env, check=True)
            print(f"{name}: 사전 컴파일 {time.monotonic() - compile_started:.3f}초", flush=True)
            command = ["./test/integration/kubernetes/run.sh", "isolated", "gateway"]
            profiles = ("gateway",)
            required.extend(suite.get("required_subtests", ()))
            env.update(CODENAME_TEST_K3S_PRODUCT="1", R3B_TEST_RUN=selection, R3B_PREBUILT_TEST_DIR=scratch)
        elif runner == "runbuild":
            command = [sys.executable, "-I", "scripts/ci/runbuild-lab.py", path, package, selection, str(evidence.resolve())]
        elif runner == "e2e-runtime":
            return product_e2e(evidence, name, suite, Path(scratch))
        passed = execute(evidence, name, command, package, suite["labs"], required, extra_env=env, profiles=profiles)
        if passed and postgres_profile:
            role_counters = sorted(counters.glob("role-*"))
            if not role_counters or any(not any(role.glob("covcounters.*")) for role in role_counters):
                raise RuntimeError(f"{name}: 제품 PostgreSQL 커버리지 미수집")
            inputs = ",".join(map(str, role_counters))
            subprocess.run(["go", "tool", "covdata", "textfmt", f"-i={inputs}",
                            f"-o={evidence / postgres_profile}"], check=True)
        return passed


def candidate_release(root=Path(".")):
    """Return the release the checked-out candidate declares; the RC ledger reads the same protected file."""
    return (root / "RELEASE").read_text().strip()


def e2e_evidence(destination, suite, release):
    """Require passed E2E scenarios and an RC ledger that is ready at the candidate release."""
    reports = list(destination.glob("run.*/e2e-results.json"))
    if len(reports) != 1:
        raise RuntimeError(f"E2E 결과 파일이 필요합니다 ({destination})")
    result = json.loads(reports[0].read_text())
    incomplete = [key for key in suite["ids"] if key.startswith("E2E-")
                  and result["scenarios"].get(key, {}).get("status") != "passed"]
    rc = json.loads(reports[0].with_name("rc-security.json").read_text())
    judged = (rc.get("release"), rc.get("candidate_release"))
    if incomplete or rc.get("ready") is not True or judged != (release, release):
        raise RuntimeError(f"필수 E2E 미통과 {incomplete}, RC 권고 증거 준비={rc.get('ready')}, "
                           f"판정 출시 버전={judged[0]}, 후보 출시 버전={release} ({reports[0]})")
    return reports[0]


def e2e_suite(evidence, name, suite):
    destination = evidence / f"{name}-evidence"
    release = candidate_release()
    # The E2E owner captures its own Go events, resource evidence and cleanup.
    return execute(evidence, name, ["make", "test-e2e"], None, suite["labs"],
                   extra_env={"CI_JOB_EVIDENCE_DIR": "", "CI_EVIDENCE_ROOT": str(destination.resolve())},
                   verify_evidence=lambda: e2e_evidence(destination, suite, release))


def suites_for_rounds():
    return json.loads(Path("scripts/ci/round-suites.json").read_text())


def implemented(suite):
    path = Path(suite["path"])
    tests = path.rglob("*_test.go") if suite.get("runner") == "e2e" else path.glob("*_test.go")
    return any(tests)


def highest_round():
    missing = [suite["ir"] for suite in suites_for_rounds() if not implemented(suite)]
    return min(missing, default=7) - 1


def run_round(evidence, selected, paths=()):
    suites = suites_for_rounds()
    integration_root = Path("test/integration")
    discovered = {str(path.parent) for path in integration_root.rglob("*_test.go")}
    registered = {suite["path"] for suite in suites}
    if unassigned := discovered - registered:
        raise RuntimeError(f"회차 배정 없는 통합 패키지: {', '.join(sorted(unassigned))}")
    eligible = [suite for suite in suites if suite["ir"] <= selected and (not paths or suite["path"] in paths)]
    if set(paths) - {suite["path"] for suite in eligible}:
        raise RuntimeError("지정 경로가 요청한 회차에 배정되지 않았습니다.")
    started = time.monotonic()
    summary = []
    for suite in eligible:
        path = Path(suite["path"])
        name = f"ir{suite['ir']}-{path.name}"
        status = "unimplemented"
        suite_started = time.monotonic()
        if not implemented(suite):
            print(f"{name}: 미구현 ({path}, {', '.join(suite['ids'])})", file=sys.stderr, flush=True)
        else:
            try:
                status = "passed" if run_suite(evidence, name, suite) else "failed"
            except ERRORS as err:
                status = "failed"
                print(f"{name}: {err}", file=sys.stderr, flush=True)
        summary.append({**suite, "status": status, "elapsed_seconds": round(time.monotonic() - suite_started, 3)})
    (evidence / "round-suites.json").write_text(json.dumps({
        "ir": selected, "elapsed_seconds": round(time.monotonic() - started, 3), "suites": summary,
    }, indent=2) + "\n")
    return all(suite["status"] == "passed" for suite in summary)


def interrupted(signum, _frame):
    raise SystemExit(128 + signum)


if __name__ == "__main__":
    os.umask(0o022)
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    try:
        mode, *args = sys.argv[1:]
        if mode == "--highest":
            print(highest_round())
        elif mode == "--product":
            sys.exit(0 if run_product(Path(args[0]), args[1]) else 1)
        elif mode == "--product-cp":
            sys.exit(0 if run_product(Path(args[0]), "product-cp-e2e") else 1)
        else:
            sys.exit(0 if run_round(Path(mode), int(args[0]), args[1:]) else 1)
    except ERRORS as err:
        sys.exit(str(err))
