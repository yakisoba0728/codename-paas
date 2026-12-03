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

from performance import run as edge_load
from process import check, output
from revision_image import REPO, build
from run import Suite, command, interrupt, write
from vm import cp_outage, first_deploy_samples, install_samples


def go_report(suite, name, tests, package):
    result = suite.go(name, tests, package)
    events = (suite.evidence / result["log"]).read_text().splitlines()
    result["measurements"] = [match[1] for line in events if line.startswith("{")
                              if (match := re.search(r"((?:PERF_|QR-)[^\n]+)", json.loads(line).get("Output", "")))]
    return result


def measure(profile, suite, result):
    if profile == "edge":
        log = suite.evidence / "fixture-build.log"
        check(command(["go", "test", "-tags=integration,e2e", "-c", "-o",
                       suite.binaries / "e2e.test", "./test/e2e"], suite.env, log) == 0,
              "에지 시험 빌드 실패")
        edge_load(suite.binaries, suite.box("edge"), suite.env, result)
    elif profile == "dind":
        result.update(suite.go("dind", ("TestDinDRollout",), "./test/integration/rollout"))
    elif profile == "cp":
        goose = output(["./scripts/ci/install-tool", "goose"], timeout=120).stdout.decode().strip()
        installed = suite.scratch / "goose"
        shutil.copyfile(goose, installed)
        installed.chmod(0o700)
        suite.env["CN_TEST_GOOSE"] = str(installed)
        result.update(go_report(suite, "rss", ("TestPerformanceOnboarding",), "./test/integration/postgres"))
    elif profile == "queue":
        result.update(go_report(suite, "queue", ("TestDispatcherConformance",), "./test/integration/queue"))
    elif profile == "revocation":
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


def main(profile):
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, interrupt)
    root = Path(os.getenv("CI_EVIDENCE_ROOT", "dist/ci")).resolve()
    root.mkdir(exist_ok=True, parents=True)
    evidence = Path(tempfile.mkdtemp(prefix=f"perf-{profile}-", dir=root))
    print(f"게이트 증거 {evidence}", flush=True)
    report = {
        "candidate_sha": output(["git", "rev-parse", "HEAD"]).stdout.decode().strip(),
        "dirty": bool(output(["git", "status", "--porcelain"]).stdout),
        "started_at": datetime.now(timezone.utc).isoformat(),
        "status": "failed",
        "observations": {},
    }
    try:
        with tempfile.TemporaryDirectory(prefix="cn-r6c-perf-", dir="/tmp") as scratch:
            suite = Suite(evidence, Path(scratch))
            measure(profile, suite, report["observations"])
        report["status"] = "passed"
    except Exception as error:
        report["error"] = str(error)
        print(report["error"], file=sys.stderr)
    finally:
        write(evidence / "performance.json", report)
    return int(report["status"] != "passed")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
