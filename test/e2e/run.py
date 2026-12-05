"""Run tagged E2E fixtures and retain versioned, sanitized evidence."""

from contextlib import nullcontext
from hashlib import file_digest
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import time
import uuid

from candidate import checkout
from chaos import backup_storage as chaos_backup, github_intake as chaos_github, postgres_faults as chaos_postgres
from parity import journey as parity_journey
from performance import docker, nearest_rank, run as edge_load
from process import Wire, check, lifecycle, output, process
from scenarios import AI_EFFECT_CONTROL, CHAOS, CURRENT, FIRST_OWNER_MFA, HELD_MCP, MCP_WRITE_JOURNEY, RELEASES, SCENARIOS
from surfaces import compare
from vm import install_samples

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts" / "ci"))
from host_k3s_lock import host_lock
from lab_resources import KUBECONFIG


AI_DEPLOY_RUNTIME = "TestE2E25DisablesStartedAIDeployment"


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


K3S_CHECKS = {"k3s-namespace", "k3s-routes"}


class Suite:
    def __init__(self, evidence, scratch, only=frozenset()):
        self.evidence = evidence
        self.only = only
        self.scratch = scratch
        self.binaries = scratch / "bin"
        self.binaries.mkdir()
        self.run_id = "cn-r6c-" + uuid.uuid4().hex
        self.env = dict(os.environ, CODENAME_IR0_GATE_ID=self.run_id, TESTCONTAINERS_RYUK_DISABLED="true", KUBECONFIG=KUBECONFIG,
                        CODENAME_TEST_POSTGRES="1", CODENAME_TEST_DIND="1", CODENAME_TEST_K3S="1")
        self.results = {}
        self.artifacts = {}

    def build(self):
        log = self.evidence / "e2e-build.log"
        check(command(["go", "build", "-trimpath", "-o", str(self.binaries) + "/", "./cmd/..."],
                      dict(self.env, CGO_ENABLED="0"), log) == 0, f"바이너리 빌드 실패 ({log.name})")
        for binary in ("codename-server", "codename-agent", "codename"):
            with (self.binaries / binary).open("rb") as stream:
                self.artifacts[binary] = "sha256:" + file_digest(stream, "sha256").hexdigest()
        log = self.evidence / "e2e-fixture-build.log"
        # Static, so the GitHub intake peer can run it inside a minimal container as the worker UID.
        check(command(["go", "test", "-tags=integration,e2e", "-c", "-o", self.binaries / "e2e.test", "./test/e2e"],
                      dict(self.env, CGO_ENABLED="0"), log) == 0, f"시험 픽스처 빌드 실패 ({log.name})")

    def go(self, name, tests, *packages, tags="integration,e2e", timeout=300, required_subtests=()):
        log = self.evidence / f"{name}.test.jsonl"
        pattern = "^(" + "|".join(tests) + ")$"
        argv = ["go", "test", f"-tags={tags}", "-json", "-count=1", f"-timeout={timeout}s", "-run", pattern, *packages]
        shared = host_lock(self.run_id) if name == "k3s-namespace" else nullcontext()
        env = self.env
        if name == "docker":
            images = self.box("dind-images")
            image_log = self.evidence / "dind-images.log"
            check(command(["scripts/ci/prepare-runner", "dind-images", images], env, image_log, timeout=180) == 0,
                  f"DinD 이미지 준비 실패 ({image_log.name})")
            env = dict(env, CN_TEST_UPLINK_AGENT=str(self.binaries / "codename-agent"), CN_TEST_DIND_IMAGE_DIR=str(images))
        with shared:
            code = command(argv, env, log, timeout=timeout + 90)
        passed, skipped, failed = set(), set(), set()
        reasons = []
        for line in log.read_text().splitlines():
            if not line.startswith("{"):
                continue
            event = json.loads(line)
            if event["Action"] == "pass" and event.get("Test"):
                passed.add(event["Test"])
            elif event["Action"] == "fail" and event.get("Test"):
                failed.add(event["Test"])
            elif event["Action"] == "output" and "QR-11 " in event.get("Output", ""):
                reasons.append(event["Output"].strip())
            elif event["Action"] == "skip":
                skipped.add(event.get("Test", event.get("Package")))
        missing = set((*tests, *required_subtests)) - passed - failed - skipped
        check(not code and not missing and not skipped,
              f"종료 {code}, 실패 {sorted(failed)}, 누락 {sorted(missing)}, skip {sorted(skipped)}"
              + (f" · {'; '.join(reasons)}" if reasons else f" · {log.name}"))
        return {"log": log.name, "tests": sorted(passed)}

    def observe(self, name, run):
        if self.only and name not in self.only and name != "cleanup":
            return
        record = {"status": "failed"}
        self.results[name] = record
        try:
            record.update({"status": "passed", "observations": run()})
        except (RuntimeError, OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
            record["reason"] = str(error)
        print(f'{name}: {record["status"]}' + (f' ({record["reason"]})' if "reason" in record else ""), flush=True)

    def boot(self):
        env = {"LANG": "C.UTF-8"}
        smoke = dict(env, CODENAME_BOOT_SMOKE="1")
        server = self.binaries / "codename-server"
        agent = self.binaries / "codename-agent"
        if os.geteuid() == 0 or os.getuid() == 0:
            for role in ("api", "gateway", "worker", "signer"):
                denied = output([server, "--role", role], env=env, expected=2)
                check(b"requires a non-root user" in denied.stderr, "CP root 실행 거부 누락")
            cp = {"status": "skipped", "reason": "CP 바이너리는 비루트 실행이 필요"}
        else:
            api_denied = output([server, "--role", "api"], env=env, expected=2)
            check(api_denied.stderr.strip() == b"api configuration is missing or invalid",
                  "설정 없는 API 역할의 실행 거부 누락")
            worker_denied = output([server, "--role", "worker"], env=env, expected=2)
            check(worker_denied.stderr.strip() == b"control plane role configuration is incomplete",
                  "설정 없는 worker 역할의 실행 거부 누락")
            samples = {role: [lifecycle(server, ["--role", role], role, smoke) for _ in range(10)]
                       for role in ("gateway", "signer")}
            cp = {role: {"samples_s": values, "p90_s": nearest_rank(values, 90)} for role, values in samples.items()}
            cp["api"] = {"missing_config": "rejected", "configured_process_check": "api-process"}
            cp["worker"] = {"missing_config": "rejected", "configured_process_check": "api-process"}
        agent_time = lifecycle(agent, ["--gateway", "https://127.0.0.1:1"], "agent", smoke, signal.SIGINT)
        version = output([self.binaries / "codename", "version", "-o", "json"], env=env)
        return {"scope": "binary-process-startup", "cp": cp, "agent_s": agent_time, "cli": json.loads(version.stdout)}

    def api_process(self):
        log = self.evidence / "api-process.log"
        # The database gate assembles the deployed API with scoped PostgreSQL logins and checks its audit effects.
        nested = os.path.relpath(self.evidence / "api-process-evidence")
        env = dict(self.env, CI_JOB_EVIDENCE_DIR="", CI_EVIDENCE_ROOT=nested)
        code = command(["scripts/ci/check", "test-migrations-database"], env, log, timeout=22 * 60)
        text = log.read_text()
        check(not code and "--- PASS: TestPostgresMigrations/APIProcessWithoutSecretFiles (" in text,
              "실제 API 프로세스의 초기 승인·신원·작업·감사 검증 실패")
        check("--- PASS: TestPostgresMigrations/WorkerProcessWithoutSecretFiles (" in text,
              "키 파일 없이 기동한 worker 프로세스의 검증 실패")
        return {"log": log.name, "db_evidence": nested}

    def box(self, name):
        path = self.scratch / name
        path.mkdir(mode=0o700)
        return path

    def edge(self):
        report = {"qr": dict.fromkeys(("QR-04", "QR-05", "QR-07"), "unmeasured")}
        try:
            edge_load(self.binaries, self.box("edge"), self.env, report)
            report["qr"] = dict.fromkeys(report["qr"], "component")
            report["summary"]["qr"] = report["qr"]
        finally:
            write(self.evidence / "edge-performance.json", report)
        return report["summary"]

    def runtime_probe(self):
        scratch = self.box("runtime")
        with process([self.binaries / "e2e.test", "-test.run=^TestServeDockerRuntime$"],
                     env=dict(self.env, CN_E2E_FIXTURE=str(scratch)),
                     graceful=signal.SIGTERM) as fixture:
            registration = json.loads(Wire(fixture.stdout).line(timeout=180))
            agent = self.binaries / "codename-agent"
            args = ["--gateway", "https://127.0.0.1:1"]
            scope = {"CODENAME_BOOT_SMOKE": "1", "STATE_DIRECTORY": str(scratch),
                     "CODENAME_AGENT_RUNTIME_CONFIG_JSON": json.dumps(registration)}
            elapsed = lifecycle(agent, args, "agent", scope)
            registration["dockerSocket"] += ".missing"
            denied = output([agent, *args], env=dict(scope, CODENAME_AGENT_RUNTIME_CONFIG_JSON=json.dumps(registration)),
                            expected=2)
            check(b"E-AGENT-002" in denied.stderr, "유실된 DinD 소켓에 대한 에이전트 부팅 거부 누락")
        return {"docker": "probed", "missing_socket": "rejected", "startup_s": elapsed}

    def vm_install(self):
        report = {}
        try:
            return install_samples(os.environ["CODENAME_E2E_VM_INSTALL_DRIVER"], report)
        finally:
            write(self.evidence / "vm-install.json", report)

    def k3s_routes(self):
        log = self.evidence / "k3s-routes.log"
        code = command(["test/integration/kubernetes/run.sh", "isolated"], self.env, log, timeout=1000)
        check(not code and log.read_text().count("--- PASS: TestRuntimeOnK3s (") == 2, "k3s Ingress·Gateway 중 필수 시험 미통과")
        return {"log": log.name}

    def optional(self, name, condition, reason, run):
        if self.only and name not in self.only:
            return
        if condition:
            self.observe(name, run)
        else:
            self.results[name] = {"status": "skipped", "reason": reason}
            print(f"{name}: skip ({reason})", flush=True)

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

    def docker_residue(self):
        label = f"codename.example/ir0-gate={self.run_id}"
        return {kind: len(docker(*args, "--filter", f"label={label}").splitlines())
                for kind, args in {"containers": ("ps", "-aq"), "networks": ("network", "ls", "-q"),
                                   "volumes": ("volume", "ls", "-q")}.items()}

    def residue(self):
        label = f"codename.example/ir0-gate={self.run_id}"
        left = self.docker_residue()
        if not self.only or self.only & K3S_CHECKS:
            namespaces = output(["kubectl", "--kubeconfig", self.env["KUBECONFIG"], "--request-timeout=10s",
                                 "get", "ns", "-l", label, "-o", "name"], timeout=15).stdout
            left["namespaces"] = len(namespaces.splitlines())
        check(not any(left.values()), f"{self.run_id} 자원 잔류 {left}")
        return left

    def e2e25(self):
        report = parity_journey(self.binaries, self.box("parity"), self.env, self.evidence)
        runtime = AI_DEPLOY_RUNTIME
        report["runtimeDisable"] = self.go("e2e-25-runtime-disable", (runtime,), "./test/e2e", tags="deploy,integration",
                                           timeout=600, required_subtests=(f"{runtime}/FirstAdministratorStepUp",
                                                                          f"{runtime}/UnsignedBeforeDisable",
                                                                          f"{runtime}/ProviderWriteDisable",
                                                                          f"{runtime}/PersistedRiskEscalationMCP"))
        return report

    def run(self):
        self.build()
        self.observe("boot", self.boot)
        self.observe("install-preflight", self.preflight)
        self.observe("runtime-probe", self.runtime_probe)
        self.observe("management", lambda: compare(self.binaries, self.box("api"), self.env))
        self.observe("e2e-25", self.e2e25)
        self.observe("chaos-postgres", lambda: chaos_postgres(self.binaries, self.box("chaos-postgres"), self.env, self.evidence,
                                                              self.run_id))
        self.observe("chaos-github", lambda: chaos_github(self.binaries, self.box("chaos-github"), self.env, self.evidence,
                                                          self.run_id))
        # Only this check starts MinIO, so the S3 toggle stays out of the component test runs.
        self.observe("chaos-backup", lambda: chaos_backup(self.binaries, self.box("chaos-backup"),
                                                          dict(self.env, CODENAME_TEST_S3="1"), self.evidence, self.run_id))
        self.observe("api-process", self.api_process)
        self.observe("edge-load", self.edge)
        self.observe("routing", self.routing)
        for name, tests, packages in COMPONENTS:
            self.observe(name, lambda: self.go(name, tests, *packages))
        self.optional("docker-postgres-restore",
                      all(os.access(f"/usr/lib/postgresql/18/bin/{tool}", os.X_OK) for tool in ("pg_dump", "pg_restore")),
                      "PostgreSQL 18 pg_dump·pg_restore가 필요",
                      lambda: self.go("docker-postgres-restore", ("TestE2E08DockerPostgresRestore",), "./test/e2e"))
        self.optional("backup-postgres",
                      all(os.access(f"/usr/lib/postgresql/18/bin/{tool}", os.X_OK) for tool in ("pg_dump", "pg_restore")),
                      "PostgreSQL 18 pg_dump·pg_restore가 필요",
                      lambda: self.go("backup-postgres", ("TestPostgresBackupRestore",), "./test/integration/backup"))
        self.optional("k3s-routes", os.getenv("CODENAME_E2E_K3S_ROUTES") == "1",
                      "격리 k3s Ingress·Gateway 시험은 CODENAME_E2E_K3S_ROUTES=1 필요", self.k3s_routes)
        self.optional("vm-install", os.getenv("CODENAME_E2E_VM") == "1" and bool(os.getenv("CODENAME_E2E_VM_INSTALL_DRIVER")),
                      "CODENAME_E2E_VM=1 및 참조 VM 설치 드라이버가 필요", self.vm_install)
        self.observe("cleanup", self.residue)


COMPONENTS = (
    ("upgrade-rehearsal", ("TestUPF09RootRotationQuorums", "TestUPF09PinsAndSignatures",
                           "TestMetadataRollbackAndFreeze", "TestUPF09AgentNeverActivatesRejectedCandidate",
                           "TestUPF10AutoDelay", "TestUPF10CandidateObservation", "TestUPF11Transition",
                           "TestUPF11CompatibilityRevert", "TestUPF11PreflightRejectionIsAuditedWithoutLock"),
     ("./internal/platform/update", "./internal/agent/executor", "./internal/cp/local/upgrade")),
    ("upgrade-frozen-journey", ("TestE2E18FrozenReleaseJourney", "TestUPF11SigkillRecovery"), ("./internal/cp/local/upgrade",)),
    ("upgrade-queue-dind", ("TestUPINV06UpgradeRetainsAcceptedWork", "TestUPINV06UpgradeFenceHoldsOnce"), ("./test/integration/queue",)),
    ("postgres", ("TestPostgres_Bundle",), ("./internal/testkit",)),
    ("identity", ("TestBootstrapLocalOneUseAndAuditRollback", "TestSessionRotationExpiryAndRecoveryRevocation",
                  "TestStepUpConcurrentVerificationAndUse", "TestTokenRevocationRequiresBoundMFAAndAudits",
                  "TestIR1C01Bootstrap", "TestIR1C01RejectsBeforeEffects", "TestPolicyCatalogMatchesOpenAPI",
                  "TestE2E25AutomationCannotAuthorizeHumanEvidence"),
     ("./internal/domain/identity", "./test/integration/api", "./test/integration/identity", "./test/security/identity")),
    ("enrollment", ("TestEnrollmentRequiresBothProofsAndExactApproval", "TestTokenScopeExpiryAndAtomicConsumption",
                    "TestEnrollmentPollBindsRequestChallengeAndCSRKey",
                    "TestExpiredReturnRequiresApprovedNewKey", "TestCertificateRenewalOverlapAndRevocation"),
     ("./test/integration/pki",)),
    ("agent-wire", ("TestEnrollmentListenerIsPinnedLimitedAndSeparate", "TestOperationsListenerRequiresClientCertificate",
                    "TestBothDirectionsAndOrderReversal", "TestIdleRevocationClosesStream", "TestAckLostBeforeAndAfterCommit"),
     ("./test/integration/agent",)),
    ("queue", ("TestDispatcherConformance",), ("./test/integration/queue",)),
    ("docker", ("TestDinD",), ("./test/integration/docker",)),
    ("k3s-namespace", ("TestK3s_NamespaceBoundary",), ("./internal/testkit",)),
    ("rollout", ("TestDinDRollout",), ("./test/integration/rollout",)),
    ("plans", ("TestIR4C01ApplyRechecksReviewedBoundary", "TestIR4C01ConfirmationRaceAcrossPlans",
               "TestIR4C01IrreversibleAIRequiresHumanApproval", "TestIR4C01EscalationHoldsUntilFreshHumanMFA"),
     ("./test/integration/plans",)),
    ("supply", ("TestGitHubPollAndCommitVerification", "TestOCIRegistryPinsManifest"), ("./test/integration/supply",)),
    ("backup-recovery", ("TestArchiveVerifiesBeforeRestore", "TestRecoveryFencesOldGenerationAfterCheckpointReplay",
                         "TestBreakGlassRequiresMFAAndReissuance", "TestCheckpointReplicaRejectsTamperAndMissingSuffix"),
     ("./internal/adapters/backup", "./internal/domain/recovery")),
    ("providers-contract", ("TestCloudflareDNSLifecycle", "TestCloudflareTunnelLifecycle",
                            "TestCloudflareRotationRejectsStaleToken", "TestTailscaleKeyLifecycle"),
     ("./internal/adapters/cloudflare", "./internal/adapters/tailscale")),
    ("secrets", ("TestIR5A01StageBinding", "TestIR5A01NodeDelivery", "TestIR5A01ProviderCredential"), ("./test/integration/secrets",)),
    ("observability", ("TestOperationStreamRecordsMatchOpenAPI",), ("./test/integration/observability",)),
    ("mcp-contract", ("TestStdioResponses", "TestStdioReadToolsMatchREST", "TestStdioToolsetDenials", "TestSecurity_PromptInjectionAndStepUp"), ("./test/contract/mcp",)),
    ("full-stack", ("TestStackServesTheOwner", "TestStackEnrollsANode"), ("./test/e2e",)),
)


def exposed_operations():
    return set(re.findall(r"^\s+-\s+(\S+)$", Path("internal/cp/rest/exposure.yaml").read_text(), re.M))


def out_of_scope(item):
    return RELEASES.index(item.first) > RELEASES.index(CURRENT)


def journey_status(results, item, blocked):
    statuses = {results.get(part, {}).get("status") for part in item.checks}
    if "failed" in statuses:
        return "failed"
    if out_of_scope(item):
        return "deferred"
    if item.journey and results.get(item.journey, {}).get("status") == "passed":
        return "partial" if blocked else "passed"
    return "skipped"


def journeys(results):
    exposed = exposed_operations()
    records = {}
    for key, item in SCENARIOS.items():
        rest = [operation for operation in item.rest if operation not in exposed]
        units = list(item.units)
        if key == "E2E-25":
            observation = results.get(item.journey, {}).get("observations", {})
            runtime = observation.get("runtimeDisable", {})
            if runtime:
                units = [unit for unit in units if unit not in (FIRST_OWNER_MFA, HELD_MCP)]
            if f"{AI_DEPLOY_RUNTIME}/ProviderWriteDisable" in runtime.get("tests", ()):
                units.remove(AI_EFFECT_CONTROL)
            if observation.get("mcpWriteJourney"):
                units.remove(MCP_WRITE_JOURNEY)
        records[key] = {
            "journey": item.name,
            **({"qr": {"QR-08": "unmeasured"}} if key == "E2E-18" else {}),
            "status": journey_status(results, item, rest or units),
            "first_rc": item.first,
            "checks": list(item.checks),
            "journey_check": item.journey,
            "blocked_by": {"rest": rest, "units": units},
            # Operations exposed since the ledger was written are candidates for activating the journey.
            "exposed_rest": [operation for operation in item.rest if operation in exposed],
            "remaining": " · ".join(units) if key == "E2E-25" else item.remaining,
            "dependency": " · ".join(rest + units),
            "missing_opt_ins": [toggle for toggle in item.toggles if os.getenv(toggle) != "1"],
        }
    return records


def chaos(results):
    exposed = exposed_operations()
    records = {}
    for key, item in CHAOS.items():
        statuses = {results.get(part, {}).get("status") for part in item.checks + item.injection}
        injected = {part: results.get(part, {}).get("status", "unrun") for part in item.injection}
        blocked = {"rest": [operation for operation in item.rest if operation not in exposed], "units": list(item.units)}
        if "failed" in statuses:
            status = "failed"
        elif out_of_scope(item):
            status = "deferred"
        elif injected and all(value == "passed" for value in injected.values()):
            # Only a passed process-level injection lifts a CH above component evidence.
            status = "partial" if blocked["rest"] or blocked["units"] else "passed"
        else:
            status = "partial" if item.evidence else "missing"
        records[key] = {"injection": item.name, "layer": item.layer, "status": status, "first_rc": item.first,
                        "checks": list(item.checks), "evidence": list(item.evidence), "injection_checks": injected,
                        "harness": list(item.harness), "exposed_rest": [operation for operation in item.rest if operation in exposed],
                        "blocked_by": blocked}
    return records


def ledger_line(key, record, results):
    parts = ", ".join(f'{part}={results.get(part, {}).get("status", "unrun")}'
                      for part in [*record["checks"], *record.get("injection_checks", {})])
    blocked = record["blocked_by"]
    name = record.get("journey") or record["injection"]
    return (f'{key} {record["status"]} {name}' + (f" | {parts}" if parts else "")
            + (f' | 첫 RC {record["first_rc"]}' if record["status"] == "deferred" else "")
            + (f' | 근거 {len(record["evidence"])}건' if "evidence" in record else "")
            + (f' | 미노출 REST {"·".join(blocked["rest"])}' if blocked["rest"] else "")
            + (f' | 차단 {" / ".join(blocked["units"])}' if blocked["units"] else "")
            + (f' | 미설정 {", ".join(record["missing_opt_ins"])}' if record.get("missing_opt_ins") else ""))


def interrupt(signum, _frame):
    raise SystemExit(128 + signum)


def main(evidence, only=frozenset()):
    signal.signal(signal.SIGTERM, interrupt)
    signal.signal(signal.SIGINT, interrupt)
    if not only or "e2e-25" in only:
        goose = os.getenv("CN_TEST_GOOSE", "")
        check(goose and Path(goose).is_file() and os.access(goose, os.X_OK),
              "E2E-25에는 실행 가능한 CN_TEST_GOOSE가 필요합니다 (scripts/ci/install-tool goose)")
    sha, dirty = checkout()
    with tempfile.TemporaryDirectory(prefix="cn-r6c-", dir="/tmp") as directory:
        suite = Suite(evidence, Path(directory), only)
        try:
            suite.run()
        finally:
            records, faults = journeys(suite.results), chaos(suite.results)
            write(evidence / "e2e-results.json", {
                "candidate_sha": sha, "dirty": dirty, "run_id": suite.run_id, "only": sorted(only),
                "binary_digests": suite.artifacts, "checks": suite.results, "scenarios": records, "chaos": faults,
                "vm_install_p90": suite.results.get("vm-install", {"status": "unrun"}),
            })
            status_rows = ["scenario\tstatus\tchecks\tskip_reason"]
            for key, record in records.items():
                reason = record["dependency"] if record["status"] == "skipped" else ""
                status_rows.append("\t".join((key, record["status"], ",".join(record["checks"]), reason)))
            (evidence / "scenario-status.tsv").write_text("\n".join(status_rows) + "\n", encoding="utf-8")
            for key, record in [*records.items(), *faults.items()]:
                print(ledger_line(key, record, suite.results), flush=True)
    unknown = only - suite.results.keys()
    check(not unknown, f"알 수 없는 점검 {sorted(unknown)}")
    return int(any(item["status"] == "failed" for item in suite.results.values()))


if __name__ == "__main__":
    try:
        # An optional second argument such as "e2e-25,plans" runs only those checks and the cleanup check.
        selected = frozenset(filter(None, sys.argv[2].split(","))) if len(sys.argv) > 2 else frozenset()
        sys.exit(main(Path(sys.argv[1]).resolve(), selected))
    except (RuntimeError, OSError, subprocess.SubprocessError) as error:
        sys.exit(str(error))
