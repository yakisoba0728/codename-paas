"""Run one performance profile with isolated resources and SHA-bound evidence."""

from datetime import datetime, timezone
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
from process import check, output
from revision_image import REPO, build
from run import Suite, command, interrupt, write
from vm import cp_outage, first_deploy_samples, install_samples


def go_report(suite, name, tests, package, **options):
    result = suite.go(name, tests, package, **options)
    events = (suite.evidence / result["log"]).read_text().splitlines()
    result["measurements"] = [match[1] for line in events if line.startswith("{")
                              if (match := re.search(r"((?:PERF_|QR-)[^\n]+)", json.loads(line).get("Output", "")))]
    return result


PROFILES = {
    "edge": {"QR-04": "component", "QR-05": "component", "QR-07": "component"},
    "dind": {"QR-04": "component", "QR-05": "component"},
    "cp": {"QR-11": "release"},
    "queue": {"QR-02": "component"},
    "revocation": {"QR-14": "component"},
    "k3s-gateway": {"QR-04": "component"},
    "k3s-ingress": {"QR-04": "component"},
    "mixed": {"QR-12": "unmeasured"},
    "onboarding": {"QR-10": "release"},
    "outage": {"QR-06": "release"},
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
        result.update(go_report(suite, "dind", ("TestDinDRollout",), "./test/integration/rollout"))
    elif profile == "cp":
        result["log"] = "rss.test.jsonl"
        goose = output(["./scripts/ci/install-tool", "goose"], timeout=120).stdout.decode().strip()
        installed = suite.scratch / "goose"
        shutil.copyfile(goose, installed)
        installed.chmod(0o700)
        suite.env["CN_TEST_GOOSE"] = str(installed)
        result.update(go_report(suite, "rss", ("TestPerformanceOnboarding",), "./test/integration/postgres",
                                tags="integration,cpperformance"))
        operational = any(value.startswith("PERF_CP_RESULT operational ") for value in result["measurements"])
        result["scope"] = "operational-role-idle" if operational else "api-worker-diagnostic"
        if not operational:
            return "운영 경로 미조립"
    elif profile == "queue":
        result["scope"] = "dispatcher-conformance"
        result.update(go_report(suite, "queue", ("TestDispatcherConformance",), "./test/integration/queue"))
    elif profile == "revocation":
        result["scope"] = "agent-stream-revocation"
        result.update(go_report(suite, "revocation", ("TestRevocationAfterAcceptance", "TestIdleRevocationClosesStream"),
                                "./test/integration/agent"))
    elif profile in ("k3s-gateway", "k3s-ingress"):
        assets = suite.box("images")
        _, digest, _ = build(assets)
        env = dict(suite.env, CODENAME_K3S_IMAGE_ARCHIVE_DIR=str(assets), CN_PERF_K3S="1",
                   CN_PERF_K3S_IMAGE=REPO, CN_PERF_K3S_DIGEST=digest)
        log = suite.evidence / "k3s.log"
        result["log"] = log.name
        check(command(["test/integration/kubernetes/run.sh", "isolated", profile.removeprefix("k3s-")],
                      env, log, timeout=300) == 0, "일회용 k3s 픽스처 관측 실패")
        result["probe"] = next(json.loads(line) for line in log.read_text().splitlines() if line.startswith('{"profile":'))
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
        "status": "failed",
        "observations": {},
        "qr": dict.fromkeys(verdicts, "unmeasured"),
    }
    try:
        check(not dirty, "변경되거나 숨겨진 추적 파일이 있는 작업 트리")
        check(host[0]["load"][0] <= 48, "실행 시작 시 1분 부하 48 초과")
        observer.start()
        with tempfile.TemporaryDirectory(prefix="cn-r6c-perf-", dir="/tmp") as scratch:
            suite = Suite(evidence, Path(scratch))
            skipped = measure(profile, suite, report["observations"])
        stopped.set()
        observer.join()
        host.append(load_sample())
        final_sha, final_dirty = checkout()
        report.update(final_sha=final_sha, final_dirty=final_dirty)
        check(final_sha == sha and not final_dirty, "실행 중 후보 SHA 또는 작업 트리 변경")
        check(all(sample["load"][0] <= 48 for sample in host), "측정 중 1분 부하 48 초과")
        if skipped:
            report.update(status="skipped", reason=skipped)
        else:
            report.update(status="passed", qr=verdicts)
        print(f'{profile}: {report["status"]} · {report["qr"]}', flush=True)
    except Exception as error:
        report["error"] = str(error)
        print(report["error"], file=sys.stderr)
    finally:
        stopped.set()
        if observer.is_alive():
            observer.join()
        write(evidence / "performance.json", report)
    return int(report["status"] == "failed")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
