"""Run tagged E2E fixtures and retain versioned, sanitized evidence."""

import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import uuid

from performance import docker, nearest_rank, run as edge_load
from process import Wire, check, lifecycle, output, process
from scenarios import SCENARIOS
from surfaces import compare


def write(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def command(argv, env, log, timeout=390):
    with log.open("wb") as stream, subprocess.Popen(
        argv, env=env, stdout=stream, stderr=subprocess.STDOUT, start_new_session=True,
    ) as child:
        try:
            return child.wait(timeout=timeout)
        finally:
            if child.poll() is None:
                os.killpg(child.pid, signal.SIGTERM)
                try:
                    child.wait(timeout=95)
                except subprocess.TimeoutExpired:
                    os.killpg(child.pid, signal.SIGKILL)
                    child.wait(timeout=5)


class Suite:
    def __init__(self, evidence, scratch):
        self.evidence = evidence
        self.scratch = scratch
        self.binaries = scratch / "bin"
        self.binaries.mkdir()
        self.run_id = "cn-r6c-" + uuid.uuid4().hex
        self.env = dict(os.environ, CODENAME_IR0_GATE_ID=self.run_id, TESTCONTAINERS_RYUK_DISABLED="true", KUBECONFIG="/etc/rancher/k3s/k3s.yaml",
                        CODENAME_TEST_POSTGRES="1", CODENAME_TEST_DIND="1", CODENAME_TEST_K3S="1")
        self.results = {}

    def build(self):
        log = self.evidence / "e2e-build.log"
        check(command(["go", "build", "-trimpath", "-p", "8", "-o", str(self.binaries) + "/", "./cmd/..."],
                      dict(self.env, CGO_ENABLED="0"), log) == 0, f"바이너리 빌드 실패 ({log.name})")
        log = self.evidence / "e2e-fixture-build.log"
        check(command(["go", "test", "-tags=integration,e2e", "-c", "-o", self.binaries / "e2e.test", "./test/e2e"],
                      self.env, log) == 0, f"시험 픽스처 빌드 실패 ({log.name})")

    def go(self, name, tests, *packages):
        log = self.evidence / f"{name}.test.jsonl"
        pattern = "^(" + "|".join(tests) + ")$"
        argv = ["go", "test", "-tags=integration,e2e", "-json", "-count=1", "-timeout=5m", "-run", pattern, *packages]
        code = command(argv, self.env, log)
        passed, skipped = set(), set()
        for line in log.read_text().splitlines():
            if not line.startswith("{"):
                continue
            event = json.loads(line)
            if event["Action"] == "pass" and event.get("Test"):
                passed.add(event["Test"])
            elif event["Action"] == "skip":
                skipped.add(event.get("Test", event.get("Package")))
        missing = set(tests) - passed
        check(not code and not missing and not skipped, f"종료 {code}, 누락 {sorted(missing)}, skip {sorted(skipped)}")
        return {"log": log.name, "tests": sorted(passed)}

    def observe(self, name, run):
        record = {"status": "failed"}
        self.results[name] = record
        try:
            record.update({"status": "passed", "observations": run()})
        except (RuntimeError, OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
            record["reason"] = str(error)
        print(f'{name}: {record["status"]}' + (f' ({record["reason"]})' if "reason" in record else ""), flush=True)

    def boot(self):
        env = {"LANG": "C.UTF-8"}
        server = self.binaries / "codename-server"
        agent = self.binaries / "codename-agent"
        if os.geteuid() == 0 or os.getuid() == 0:
            for role in ("api", "gateway", "worker", "signer"):
                denied = output([server, "--role", role], env=env, expected=2)
                check(b"requires a non-root user" in denied.stderr, "CP root 실행 거부 누락")
            cp = {"status": "skipped", "reason": "CP 바이너리는 비루트 실행이 필요"}
        else:
            samples = {role: [lifecycle(server, ["--role", role], role, env) for _ in range(10)]
                       for role in ("api", "gateway", "worker", "signer")}
            cp = {role: {"samples_s": values, "p90_s": nearest_rank(values, 90)} for role, values in samples.items()}
        agent_time = lifecycle(agent, ["--gateway", "https://127.0.0.1:1"], "agent", env, signal.SIGINT)
        version = output([self.binaries / "codename", "version", "-o", "json"], env=env)
        return {"scope": "binary-process-startup", "cp": cp, "agent_s": agent_time, "cli": json.loads(version.stdout)}

    def box(self, name):
        path = self.scratch / name
        path.mkdir(mode=0o700)
        return path

    def edge(self):
        report = {}
        try:
            edge_load(self.binaries, self.box("edge"), self.env, report)
        finally:
            write(self.evidence / "edge-performance.json", report)
        return report["summary"]

    def runtime_probe(self):
        with process([self.binaries / "e2e.test", "-test.run=^TestServeDockerRuntime$"], env=self.env,
                     graceful=signal.SIGTERM) as fixture:
            registration = json.loads(Wire(fixture.stdout).line(timeout=180))
            agent = self.binaries / "codename-agent"
            args = ["--gateway", "https://127.0.0.1:1"]
            config = json.dumps(registration)
            scope = {"CODENAME_AGENT_RUNTIME_CONFIG_JSON": config}
            elapsed = lifecycle(agent, args, "agent", scope)
            registration["dockerSocket"] += ".missing"
            denied = output([agent, *args], env={"CODENAME_AGENT_RUNTIME_CONFIG_JSON": json.dumps(registration)},
                            expected=2)
            check(b"E-AGENT-002" in denied.stderr, "유실된 DinD 소켓에 대한 에이전트 부팅 거부 누락")
        return {"docker": "probed", "missing_socket": "rejected", "startup_s": elapsed}

    def routing(self):
        log = self.evidence / "routing.log"
        code = command(["deploy/lab/access/run.sh"], self.env, log)
        check(not code and "--- PASS: TestTraefikAccessBoundaries" in log.read_text(), "Traefik 관리·앱 경계 미통과")
        return {"log": log.name}

    def preflight(self):
        samples = []
        log = self.evidence / "install-preflight.log"
        for _ in range(10):
            start = time.monotonic()
            with log.open("ab") as stream:
                result = subprocess.run(["deploy/install/preflight.sh"], env=self.env, stdout=stream,
                                        stderr=subprocess.STDOUT, timeout=60, check=False)
            check(result.returncode == 0, "설치 사전 확인 실패")
            samples.append(time.monotonic() - start)
        return {"scope": "existing-host-preflight", "samples_s": samples, "p90_s": nearest_rank(samples, 90),
                "log": log.name}

    def residue(self):
        label = f"codename.example/ir0-gate={self.run_id}"
        left = {kind: len(docker(*args, "--filter", f"label={label}").splitlines())
                for kind, args in {"containers": ("ps", "-aq"), "networks": ("network", "ls", "-q"),
                                   "volumes": ("volume", "ls", "-q")}.items()}
        namespaces = output(["kubectl", "--kubeconfig", self.env["KUBECONFIG"], "--request-timeout=10s",
                             "get", "ns", "-l", label, "-o", "name"], timeout=15).stdout
        left["namespaces"] = len(namespaces.splitlines())
        check(not any(left.values()), f"{self.run_id} 자원 잔류 {left}")
        return left

    def run(self):
        self.build()
        self.observe("boot", self.boot)
        self.observe("install-preflight", self.preflight)
        self.observe("runtime-probe", self.runtime_probe)
        self.observe("management", lambda: compare(self.binaries, self.box("api"), self.env))
        self.observe("edge-load", self.edge)
        self.observe("routing", self.routing)
        for name, tests, packages in COMPONENTS:
            self.observe(name, lambda: self.go(name, tests, *packages))
        self.observe("cleanup", self.residue)


COMPONENTS = (
    ("postgres", ("TestPostgres_Bundle",), ("./internal/testkit",)),
    ("identity", ("TestBootstrapLocalOneUseAndAuditRollback", "TestSessionRotationExpiryAndRecoveryRevocation",
                  "TestStepUpConcurrentVerificationAndUse", "TestTokenRevocationRequiresBoundMFAAndAudits",
                  "TestIR1C01Bootstrap", "TestIR1C01RejectsBeforeEffects", "TestPolicyCatalogMatchesOpenAPI",
                  "TestE2E25AutomationCannotAuthorizeHumanEvidence"),
     ("./internal/domain/identity", "./test/integration/api", "./test/integration/identity", "./test/security/identity")),
    ("enrollment", ("TestEnrollmentRequiresBothProofsAndExactApproval", "TestTokenScopeExpiryAndAtomicConsumption",
                    "TestExpiredReturnRequiresApprovedNewKey", "TestCertificateRenewalOverlapAndRevocation"),
     ("./test/integration/pki",)),
    ("agent-wire", ("TestEnrollmentListenerIsPinnedLimitedAndSeparate", "TestOperationsListenerRequiresClientCertificate",
                    "TestBothDirectionsAndOrderReversal", "TestIdleRevocationClosesStream", "TestAckLostBeforeAndAfterCommit"),
     ("./test/integration/agent",)),
    ("docker", ("TestDinD",), ("./test/integration/docker",)),
    ("k3s-namespace", ("TestK3s_NamespaceBoundary",), ("./internal/testkit",)),
    ("rollout", ("TestDinDRollout",), ("./test/integration/rollout",)),
    ("queue", ("TestDispatcherConformance",), ("./test/integration/queue",)),
    ("supply", ("TestGitHubPollAndCommitVerification", "TestOCIRegistryPinsManifest"), ("./test/integration/supply",)),
    ("secrets", ("TestIR5A01StageBinding", "TestIR5A01NodeDelivery", "TestIR5A01ProviderCredential"), ("./test/integration/secrets",)),
    ("observability", ("TestOperationStreamRecordsMatchOpenAPI",), ("./test/integration/observability",)),
    ("mcp-contract", ("TestStdioResponses", "TestStdioPlanThenApply", "TestSecurity_PromptInjectionAndStepUp"), ("./test/contract/mcp",)),
)


def journeys(results):
    return {
        key: {
            "journey": name,
            "status": "failed" if any(results.get(part, {}).get("status") == "failed" for part in parts) else "skipped",
            "checks": list(parts),
            "dependency": reason,
            "missing_opt_ins": [toggle for toggle in toggles if os.getenv(toggle) != "1"],
        }
        for key, (name, parts, reason, toggles) in SCENARIOS.items()
    }


def interrupt(signum, _frame):
    raise SystemExit(128 + signum)


def main(evidence):
    signal.signal(signal.SIGTERM, interrupt)
    signal.signal(signal.SIGINT, interrupt)
    sha = output(["git", "rev-parse", "HEAD"]).stdout.decode().strip()
    dirty = bool(output(["git", "status", "--porcelain"]).stdout)
    with tempfile.TemporaryDirectory(prefix="cn-r6c-", dir="/tmp") as directory:
        suite = Suite(evidence, Path(directory))
        try:
            suite.run()
        finally:
            records = journeys(suite.results)
            write(evidence / "e2e-results.json", {
                "candidate_sha": sha, "dirty": dirty, "run_id": suite.run_id, "checks": suite.results, "scenarios": records,
                "vm_install_p90": {"status": "unmeasured", "reason": records["E2E-01"]["dependency"]},
            })
            for key, record in records.items():
                parts = ", ".join(f'{part}={suite.results.get(part, {}).get("status", "unrun")}' for part in record["checks"])
                gates = ", ".join(record["missing_opt_ins"])
                print(f'{key} {record["status"]} {record["dependency"]}' + (f" | {parts}" if parts else "")
                      + (f" | 미설정 {gates}" if gates else ""), flush=True)
    return int(any(item["status"] == "failed" for item in suite.results.values()))


if __name__ == "__main__":
    try:
        sys.exit(main(Path(sys.argv[1]).resolve()))
    except (RuntimeError, OSError, subprocess.SubprocessError) as error:
        sys.exit(str(error))
