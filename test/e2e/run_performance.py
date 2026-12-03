"""Run one performance profile with isolated resources and SHA-bound evidence."""

from datetime import datetime, timezone
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import signal
import sys
import tempfile
import threading

from candidate import checkout, load_sample
from performance import run as edge_load
from process import MeasurementFailure, check, output
from revision_image import REPO, build
from run import Suite, command, interrupt, write
from vm import cp_outage, first_deploy_samples, install_samples


def go_report(suite, name, tests, package, result, **options):
    log = suite.evidence / f"{name}.test.jsonl"
    result["log"] = log.name
    try:
        result.update(suite.go(name, tests, package, **options))
    except RuntimeError:
        result["failed_qr"] = failed_assertions(log)
        raise
    finally:
        result["measurements"] = [
            match[1] for item in test_output(log)
            if (match := re.search(r"((?:PERF_|QR-)[^\n]+)", item))
        ]
        invalid = [json.loads(item.removeprefix("PERF_CP_INVALID "))
                   for item in result["measurements"] if item.startswith("PERF_CP_INVALID ")]
        if invalid:
            result["invalid_activities"] = invalid


def test_output(log):
    if log.is_file():
        with log.open() as stream:
            for line in stream:
                if line.startswith("{"):
                    yield json.loads(line).get("Output", "")


def failed_assertions(log):
    started, failed = {}, {}
    for item in test_output(log):
        if match := re.search(r"PERF_QR_STARTED (QR-\d+)\b", item):
            started[match[1]] = "measurement_failed_after_start"
        if match := re.search(r"PERF_QR_FAILURE (QR-\d+) (\S+)", item):
            failed[match[1]] = match[2]
    return failed or started


PROFILES = {
    "edge": {"QR-04": "component", "QR-05": "component", "QR-07": "component"},
    "dind": {"QR-04": "component", "QR-05": "component"},
    "cp": {"QR-11": "lab"},
    "queue": {"QR-02": "component"},
    "revocation": {"QR-14": "component"},
    "k3s-gateway": {"QR-04": "unmeasured"},
    "k3s-ingress": {"QR-04": "unmeasured"},
    "mixed": {"QR-12": "unmeasured"},
    "onboarding": {"QR-10": "vm-candidate"},
    "outage": {"QR-06": "vm-candidate"},
}


def measure(profile, suite, result):
    if profile == "edge":
        log = suite.evidence / "fixture-build.log"
        check(command(["go", "test", "-tags=integration,e2e", "-c", "-o",
                       suite.binaries / "e2e.test", "./test/e2e"], suite.env, log) == 0,
              "에지 시험 빌드 실패")
        edge_load(suite.binaries, suite.box("edge"), suite.env, result)
    elif profile == "dind":
        result["scope"] = "dind-runtime-conformance"
        go_report(suite, "dind", ("TestDinDRollout",), "./test/integration/rollout", result)
    elif profile == "cp":
        result.update(log="rss.test.jsonl", scope="cp-idle-rss")
        goose = output(["./scripts/ci/install-tool", "goose"], timeout=120).stdout.decode().strip()
        installed = suite.scratch / "goose"
        shutil.copyfile(goose, installed)
        installed.chmod(0o700)
        suite.env["CN_TEST_GOOSE"] = str(installed)
        try:
            go_report(suite, "rss", ("TestPerformanceOnboarding",), "./test/integration/postgres", result,
                      tags="integration,cpperformance")
        finally:
            if any(value.startswith("PERF_CP_RESULT operational=true ") for value in result.get("measurements", ())):
                result["scope"] = "operational-role-idle"
            elif any(value.startswith("PERF_CP_SAMPLE ") for value in result.get("measurements", ())):
                result["scope"] = "api-worker-diagnostic"
    elif profile == "queue":
        result["scope"] = "dispatcher-conformance"
        go_report(suite, "queue", ("TestDispatcherConformance",), "./test/integration/queue", result)
    elif profile == "revocation":
        result["scope"] = "agent-stream-revocation"
        go_report(suite, "revocation", ("TestRevocationAfterAcceptance", "TestIdleRevocationClosesStream"),
                  "./test/integration/agent", result)
    elif profile in ("k3s-gateway", "k3s-ingress"):
        assets = suite.box("images")
        _, digest, _ = build(assets)
        env = dict(suite.env, CODENAME_K3S_IMAGE_ARCHIVE_DIR=str(assets), CN_PERF_K3S="1",
                   CN_PERF_K3S_IMAGE=REPO, CN_PERF_K3S_DIGEST=digest)
        log = suite.evidence / "k3s.log"
        result["log"] = log.name
        code = command(["test/integration/kubernetes/run.sh", "isolated", profile.removeprefix("k3s-")],
                       env, log, timeout=300)
        probe = next((json.loads(line) for line in log.read_text().splitlines() if line.startswith('{"profile":')), None)
        if probe is not None:
            result["probe"] = probe
        if code and probe and (probe["errors"] or probe["observed_rps"] < 19.8):
            raise MeasurementFailure("QR-04", "일회용 k3s 전환 표본의 응답 또는 달성 부하 기준 미달")
        check(code == 0 and probe is not None, "일회용 k3s 픽스처 관측 실패")
    elif profile == "mixed":
        log = suite.evidence / "mixed.log"
        result.update(scope="dind-k3s-and-in-memory-diagnostics", log=log.name)
        env = dict(suite.env, CODENAME_TEST_MIXED="1")
        check(command(["test/integration/kubernetes/run.sh", "isolated", "gateway"], env, log, timeout=300) == 0,
              "혼합·합성 진단 실패")
    elif profile == "onboarding":
        driver = os.getenv("CODENAME_E2E_VM_INSTALL_DRIVER")
        check(driver, "새 참조 VM을 제공할 CODENAME_E2E_VM_INSTALL_DRIVER가 필요")
        result["install"], result["first_deploy"] = {}, {}
        install_samples(driver, result["install"])
        first_deploy_samples(driver, result["first_deploy"])
    elif profile == "outage":
        driver = os.getenv("CODENAME_E2E_VM_INSTALL_DRIVER")
        check(driver, "CP 장애 시험용 CODENAME_E2E_VM_INSTALL_DRIVER가 필요")
        cp_outage(driver, result)
    else:
        raise ValueError(f"지원하지 않는 프로필 {profile}")


def record_load(stopped, samples):
    while not stopped.wait(1):
        samples.append(load_sample())


def qualify(report, verdicts, error, skipped):
    failed = dict(report["observations"].get("failed_qr", {}))
    if isinstance(error, MeasurementFailure):
        failed[error.qr] = str(error)
    if report["observations"].get("invalid_activities"):
        report.update(status="invalid", classification="invalid", error="QR-11 측정 창의 금지 활동 또는 표본 칸 위반")
    elif error:
        report["error"] = str(error)
        report["classification"] = "assertion" if failed else "infrastructure"
        report["qr"].update({qr: "failed" for qr in failed if qr in verdicts})
        if failed:
            report["failed_assertions"] = failed
            if failed.get("QR-11") == "rss_lower_bound_exceeded":
                report["observations"]["lower_bound_exceeded"] = True
    elif skipped:
        report.update(status="skipped", reason=skipped, classification="unmeasured")
    else:
        report.update(status="passed", qr=verdicts.copy(), classification="completed")


def preserve_first_failure(root, profile, evidence, report):
    ledger = root / "first-failure"
    ledger.mkdir(exist_ok=True)
    key = f"{report['candidate_sha']}-{profile}"
    path = ledger / f"{key}.json"
    with (ledger / f"{key}.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if report["classification"] == "assertion" and not path.exists():
            with tempfile.NamedTemporaryFile(dir=ledger, prefix=key + "-", delete=False) as pending:
                temporary = Path(pending.name)
            try:
                write(temporary, {
                    "evidence": str((evidence / "performance.json").relative_to(root)),
                    "started_at": report["started_at"], "qr": report["qr"],
                    "failed_assertions": report["failed_assertions"],
                })
                temporary.replace(path)
            finally:
                temporary.unlink(missing_ok=True)
        if path.exists():
            first = json.loads(path.read_text())
            report["first_failure"] = first
            if report["status"] in ("passed", "skipped"):
                report["investigation_attempt"] = {"status": report["status"], "qr": report["qr"].copy()}
                report.update(status="failed", classification="prior_assertion")
                report["qr"].update({qr: "failed" for qr, result in first["qr"].items() if result == "failed"})


def main(profile):
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, interrupt)
    root = Path(os.getenv("CI_EVIDENCE_ROOT", "dist/ci")).resolve()
    root.mkdir(exist_ok=True, parents=True)
    evidence = Path(tempfile.mkdtemp(prefix=f"perf-{profile}-", dir=root))
    print(f"게이트 증거 {evidence}", flush=True)
    sha, dirty = checkout()
    verdicts = PROFILES[profile]
    host = [load_sample()]
    stopped = threading.Event()
    observer = threading.Thread(target=record_load, args=(stopped, host), daemon=True)
    report = {
        "candidate_sha": sha, "dirty": dirty, "host_samples": host,
        "started_at": datetime.now(timezone.utc).isoformat(),
        "status": "failed", "observations": {},
        "qr": dict.fromkeys(verdicts, "unmeasured"),
    }
    if profile == "dind":
        quarantine = json.loads(Path(__file__).with_name("dind-quarantine.json").read_text())
        report["quarantine"] = {**quarantine, "active": datetime.now(timezone.utc).isoformat() < quarantine["expires_at"]}
    error, skipped = None, None
    try:
        check(not dirty, "변경되거나 숨겨진 추적 파일이 있는 작업 트리")
        check(host[0]["load"][0] <= 48, "실행 시작 시 1분 부하 48 초과")
        observer.start()
        with tempfile.TemporaryDirectory(prefix="cn-r6c-perf-", dir="/tmp") as scratch:
            suite = Suite(evidence, Path(scratch))
            report["run_id"] = suite.run_id
            try:
                skipped = measure(profile, suite, report["observations"])
            except Exception as failure:
                error = failure
            finally:
                try:
                    report["residue"] = suite.docker_residue()
                    if any(report["residue"].values()):
                        report["cleanup_error"] = f"{suite.run_id} 자원 잔류 {report['residue']}"
                except Exception as failure:
                    report["cleanup_error"] = str(failure)
        stopped.set()
        observer.join()
        host.append(load_sample())
        final_sha, final_dirty = checkout()
        report.update(final_sha=final_sha, final_dirty=final_dirty)
        check(final_sha == sha and not final_dirty, "실행 중 후보 SHA 또는 작업 트리 변경")
        check(all(sample["load"][0] <= 48 for sample in host), "측정 중 1분 부하 48 초과")
        qualify(report, verdicts, error, skipped)
        if "cleanup_error" in report and not error:
            report.update(status="failed", classification="cleanup", qr=dict.fromkeys(verdicts, "unmeasured"))
        preserve_first_failure(root, profile, evidence, report)
        if report.get("quarantine", {}).get("active") and report["status"] == "passed":
            report["investigation_attempt"] = {"status": "passed", "qr": report["qr"].copy()}
            report.update(status="quarantined", classification="investigation",
                          qr=dict.fromkeys(verdicts, "unmeasured"))
    except Exception as failure:
        report.update(status="failed", classification="invalid", error=str(failure), qr=dict.fromkeys(verdicts, "unmeasured"))
        if error:
            report["invalid_attempt_error"] = str(error)
    finally:
        stopped.set()
        if observer.is_alive():
            observer.join()
        write(evidence / "performance.json", report)
    if report.get("error"):
        print(report["error"], file=sys.stderr)
    print(f'{profile}: {report["status"]} · {report["qr"]}', flush=True)
    return int(report["status"] in ("failed", "invalid"))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
