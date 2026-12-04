"""CH scenarios that need only the shipped API, CLI fixtures and PostgreSQL.

chaos-postgres covers CH-08 and the API slices of CH-01 (commit boundary crash points) and CH-10 (stored instants under
the fake clock). chaos-github covers the CH-12 receipt and head-admission boundary. chaos-backup covers the CH-20
storage path of destination verification through the worker role. The worker job loop, GitHub supply, gateway, signer
and agent loops are not running, so what needs them is reported as blocked by the ledger.
"""

import contextlib
from collections import Counter
from datetime import datetime
import hashlib
import hmac
import http.client
import json
import os
import secrets
import socket
import subprocess
import threading
import time
import uuid

from faults import (GATE_LABEL, RUN_LABEL, ApiProcess, Cleanup, DisposableNetwork, FakeClock, FaultProxy, Netem,
                    PostgresContainer, TlsTerminator, docker, pinned_image, wait_for_socket)
from parity import Drain, Fixture, Journey, api_started, key, stop
from process import Wire, check

PLAN_TTL = 15 * 60
AI_TOKEN_TTL = 3600  # parity.Journey.issue_ai_token


@contextlib.contextmanager
def control_plane(bin_dir, box, env, evidence, name):
    """Start TestServeControlPlane for one scenario and stop it, with its PostgreSQL container, afterwards."""
    plane = box / "control-plane"
    plane.mkdir(mode=0o700)
    with (evidence / f"{name}-fixture.log").open("wb") as log, subprocess.Popen(
            [bin_dir / "e2e.test", "-test.run=^TestServeControlPlane$"], env=dict(env, CN_E2E_FIXTURE=str(plane)),
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log) as child:
        try:
            fixture = Fixture(child)
            yield fixture, fixture.ready()
        finally:
            child.stdin.close()
            child.stdin = None
            try:
                code = child.wait(timeout=120)
            except subprocess.TimeoutExpired:
                # SIGTERM still runs the testkit cleanup that removes the PostgreSQL container.
                code = stop(child, 95)
    check(code == 0, f"{name} 제어면 픽스처 종료 코드 {code}")


def write_steps(path, steps):
    """Keep what each step observed, also when a later step failed."""
    path.write_text(json.dumps(steps, ensure_ascii=False, indent=1))


def api_process(bin_dir, env, ready, evidence, name, scanner):
    api_env = {key_: value for key_, value in env.items() if not key_.startswith("CODENAME_")}
    return ApiProcess(bin_dir / "codename-server", dict(api_env, **ready["env"]), evidence / f"{name}-api", scanner,
                      Drain, api_started)


def failure(reply, what):
    """A refused acceptance is a problem document that still carries its request ID."""
    check(reply.status >= 500 and isinstance(reply.body, dict) and reply.body.get("requestId") == reply.request_id,
          f"{what}: 5xx 문제 응답이 아님 (HTTP {reply.status})")
    return {"status": reply.status, "code": reply.body.get("code"), "retryAfter": reply.retry_after}


class PostgresFaults:
    """CH-08: PostgreSQL stop, crash, exhaustion, contention and mid-transaction failure against the shipped API."""

    def __init__(self, run, fixture, proxy, database, api, gate):
        self.run, self.fixture, self.proxy, self.database, self.api, self.gate = run, fixture, proxy, database, api, gate
        self.apps = iter(sorted(name for name in run.apps if name.startswith("chaos-")))
        self.steps = {}

    def call(self, method, path, body=None, headers=None, timeout=15):
        return self.run.rest.call(method, path, self.run.human, body, headers, timeout=timeout)

    def plan(self, idempotency, app=None):
        app = app or next(self.apps)
        body = {"baseGeneration": 1, "placementRef": self.run.apps[app]["placement"]}
        return self.call("POST", self.run.app_path(app) + "/releases/rollback/plan", body, {"Idempotency-Key": idempotency})

    def planned(self):
        return self.run.expect(self.plan(key()), 201, "되돌리기 계획").body

    def apply(self, plan, idempotency):
        return self.call("POST", f"/api/v1/change-plans/{plan['metadata']['uid']}/apply", {},
                         {"If-Match": '"' + plan["status"]["digest"] + '"', "Idempotency-Key": idempotency})

    def state(self):
        return self.fixture.ask("state")

    def unchanged(self, before, what):
        after = self.state()
        rows = ("plans", "operations", "auditEvents", "generation")
        check(all(after[name] == before[name] for name in rows), f"{what}: 접수 실패가 행을 남김 {before} → {after}")
        return after

    def replayed(self, idempotency, before, what):
        """The same request with the same key is accepted once the fault is gone, exactly once."""
        plan = self.run.expect(self.plan(idempotency, self.current), 201, f"{what} 뒤 재요청").body
        recovered = self.state()
        replay = self.run.expect(self.plan(idempotency, self.current), 201, f"{what} 뒤 재생").body
        after = self.state()
        plan_id = plan["metadata"]["uid"]
        check(replay["metadata"]["uid"] == plan_id and replay["status"]["digest"] == plan["status"]["digest"],
              f"{what}: 동일한 키가 다른 계획을 반환")
        expected = {"plans": before["plans"] + 1, "operations": before["operations"], "generation": before["generation"],
                    "lastPlan": plan_id, "lastOperation": before["lastOperation"]}
        check(all(recovered[field] == after[field] == value for field, value in expected.items()),
              f"{what}: 재요청과 멱등 재생이 계획 한 건 외에 업무 상태를 변경함")

    def outage(self, label, inject, heal):
        """Inject a fault, require side-effect-free failures, heal it and require the same request to succeed.

        inject(before) returns how many pooled API connections the fault closed, and each gets one request while the
        fault lasts. A closed connection fails its next use unless pgxpool pings it first (only after a second idle), so
        once every closed connection has met a request, the replay can only run on a connection opened after the fault.
        """
        before, idempotency = self.state(), key()
        self.current = next(self.apps)
        closed = inject(before) or 0  # None: the fault closes no pooled connection before the request
        try:
            refused = [failure(self.plan(idempotency, self.current), label) for _ in range(max(closed, 1))]
        finally:
            heal()
        self.unchanged(before, label)
        self.replayed(idempotency, before, label)
        self.steps[label] = dict(refused[0], requests=len(refused), uniform=all(item == refused[0] for item in refused))
        return refused[0]

    def restart_database(self, kill):
        def inject(before):
            self.database.stop(kill=kill)
            return before["apiConnections"]

        def heal():
            address = self.database.start()
            self.proxy.retarget(address)
            self.fixture.ask("reconnect", address=address)
        self.outage("postgres-crash" if kill else "postgres-stop", inject, heal)
        # Accepted work keeps its identity across the outage.
        self.run.expect(self.call("GET", "/api/v1/operations/" + self.accepted), 200, "중단 전 접수 작업 조회")

    def exhaustion(self):
        terminated = {}

        def inject(before):
            # The fixture returns once every API session has exited; the pool holds no other connection.
            terminated.update(self.fixture.ask("connectionLimit", limit=0))
            check(terminated["terminated"] == before["apiConnections"] >= 1,
                  f"API 풀 연결 {before['apiConnections']}개 중 {terminated['terminated']}개만 끊김")
            return terminated["terminated"]
        self.outage("connection-exhaustion", inject, lambda: self.fixture.ask("connectionLimit", limit=-1))
        self.steps["connection-exhaustion"]["terminated"] = terminated["terminated"]

    def denied_audit(self, label, before, audit, reply, action, path_ids):
        # The REST denial is audited in its own transaction after the failed tenant transaction rolls back.
        added = self.fixture.ask("audit", after=max((row["id"] for row in audit["events"]), default=0),
                                 afterInstallation=max((row["id"] for row in audit["installation"]), default=0),
                                 afterElsewhere=max((row["id"] for row in audit["elsewhere"]), default=0))
        counts = {table: len(rows) for table, rows in added.items()}
        check(counts == {"events": 1, "installation": 0, "elsewhere": 0},
              f"{label}: 조직 거부 감사 1건 필요, 실제 {counts}")
        row = added["events"][0]
        expected = {
            "org": self.run.org, "action": action, "result": "denied",
            "requestId": reply.request_id, "actor": self.run.subject, "operation": "", "plan": "",
            "fields": {"code": reply.body["code"], "pathIds": path_ids},
        }
        observed = {name: value for name, value in row.items() if name != "id"}
        observed["fields"] = json.loads(row["fields"])
        check(observed == expected, f"{label}: 실패 요청과 조직 거부 감사 행 불일치")
        after = self.unchanged(dict(before, auditEvents=before["auditEvents"] + 1), label)
        check(after["lastPlan"] == before["lastPlan"] and after["lastOperation"] == before["lastOperation"],
              f"{label}: 최신 계획 또는 작업의 ID가 바뀜")
        return dict(observed, id=row["id"])

    def audited_outage(self, label, expected_error, inject, heal):
        before, idempotency = self.state(), key()
        audit = self.fixture.ask("audit")
        self.current = next(self.apps)
        inject()
        try:
            reply = self.plan(idempotency, self.current)
            refused = failure(reply, label)
        finally:
            heal()
        check(refused == expected_error, f"{label}: 장애 응답 불일치 {refused}")
        app = self.run.apps[self.current]
        denial = self.denied_audit(label, before, audit, reply, "planReleaseRollback", {
            "orgId": self.run.org, "projectId": app["project"], "environmentId": app["environment"], "appId": app["id"],
        })
        self.replayed(idempotency, before, label)
        self.steps[label] = dict(refused, requests=1, uniform=True, audit=denial)

    def contention(self):
        self.audited_outage("tenant-lock-contention", {"status": 503, "code": "E-PLATFORM-002", "retryAfter": "1"},
                            lambda: self.fixture.ask("tenantLock", hold=True),
                            lambda: self.fixture.ask("tenantLock", hold=False))

    def settle(self):
        """Wait until PostgreSQL has ended the write transaction a fault severed (fixture: organization mutation lock)."""
        return self.fixture.ask("settle")["waitedMs"]

    def mid_transaction(self):
        rules, settled = [], []
        # The cut closes only the connection running the INSERT, and the failed request discards it.
        self.audited_outage("mid-transaction-cut", {"status": 500, "code": "E-PLATFORM-001", "retryAfter": None},
                            lambda: rules.append(self.proxy.arm("InsertChangePlan", "cut")),
                            lambda: settled.append(self.settle()))
        check(rules[0].fired.is_set(), "계획 INSERT 직후 연결 절단이 발동하지 않음")
        self.steps["mid-transaction-cut"]["settledMs"] = settled[0]

    def crash(self, label, action):
        """CH-01 commit boundary: SIGKILL the API while PostgreSQL holds or has answered the operation COMMIT."""
        plan, idempotency = self.planned(), key()
        before = self.state()
        rule = self.proxy.arm("InsertAcceptedOperation", action)
        outcome = {}

        def request():
            try:
                outcome["reply"] = self.apply(plan, idempotency)
            except (OSError, http.client.HTTPException) as error:
                outcome["error"] = type(error).__name__

        client = threading.Thread(target=request, daemon=True)
        client.start()
        check(rule.fired.wait(30), f"{label}: COMMIT 장애 지점에 도달하지 못함")
        self.api.kill()
        self.proxy.drop()
        settled = self.settle()
        client.join(30)
        check("reply" not in outcome, f"{label}: 죽은 API가 응답을 돌려줌")
        crashed = self.state()
        committed = action == "hold-reply"
        check(crashed["operations"] == before["operations"] + int(committed),
              f"{label}: 크래시 뒤 작업 수 {crashed['operations']}, 이전 {before['operations']}")
        self.api.start()
        replay = self.run.expect(self.apply(plan, idempotency), 202, f"{label} 재시작 뒤 재요청").body
        after = self.state()
        check(after["operations"] == before["operations"] + 1, f"{label}: 재요청 뒤 작업이 하나가 아님")
        if committed:
            check(replay["metadata"]["uid"] == crashed["lastOperation"], f"{label}: 재요청이 커밋된 작업과 다른 ID를 돌려줌")
        self.run.expect(self.call("GET", "/api/v1/operations/" + replay["metadata"]["uid"]), 200, f"{label} 작업 조회")
        self.steps[label] = {"clientError": outcome.get("error"), "committedBeforeReply": committed,
                             "operation": replay["metadata"]["uid"], "settledMs": settled}

    def network(self):
        """netem on the PostgreSQL container: bounded delay keeps serving, total loss ends at the request budget."""
        netem = Netem(self.database.id, self.gate)
        # The request makes multiple database round trips within the API's 15-second budget.
        delay_ms = 200
        netem.delay(delay_ms)
        try:
            started = time.monotonic()
            self.state()
            measured = time.monotonic() - started
            check(measured >= delay_ms / 1000, f"netem 지연이 왕복에 반영되지 않음 ({measured:.3f}s)")
            delayed = self.call("GET", "/api/v1/operations/" + self.accepted, timeout=30)
            self.run.expect(delayed, 200, "지연 중 조회")
        finally:
            netem.clear()
        netem.loss()
        try:
            started = time.monotonic()
            blocked = self.call("GET", "/api/v1/operations/" + self.accepted, timeout=60)
            waited = time.monotonic() - started
        finally:
            netem.clear()
        refused = failure(blocked, "PostgreSQL 패킷 손실")
        check(refused["status"] == 503 and refused["code"] == "E-PLATFORM-002" and refused["retryAfter"] == "1",
              f"요청 예산 만료가 일시적 가용성 503이 아님 {refused}")
        self.run.expect(self.call("GET", "/api/v1/operations/" + self.accepted), 200, "손실 해제 뒤 조회")
        self.steps["netem"] = {"delayMs": delay_ms, "measuredS": round(measured, 3), "loss": refused, "lossWaitS": round(waited, 1)}

    def stored_time(self):
        """Fake clock: move stored instants back the way a forward jump of the CP clock would leave them."""
        clock = FakeClock(self.fixture)
        # A plan's expiry is part of its review digest, so moving it is caught as tampering, not taken as expiry.
        plan = self.planned()
        plan_id = plan["metadata"]["uid"]
        clock.advance("change_plans", plan_id, PLAN_TTL + 1)
        before, audit = self.state(), self.fixture.ask("audit")
        label = "만료 시각을 옮긴 계획 적용"
        reply = self.apply(plan, key())
        tampered = failure(reply, label)
        check(tampered["status"] == 500 and tampered["code"] == "E-PLATFORM-001",
              f"만료 시각을 옮긴 계획이 무결성 오류로 거부되지 않음 {tampered}")
        denial = self.denied_audit(label, before, audit, reply, "applyChangePlan", {"planId": plan_id})
        # A token's expiry is compared with the API clock alone, so the same move expires it before any effect.
        token, token_id = self.run.issue_ai_token()
        app = next(self.apps)
        read = self.run.app_path(app) + "/revisions"
        self.run.expect(self.run.rest.call("GET", read, token), 200, "만료 전 AI 토큰 조회")
        clock.advance("api_tokens", token_id, AI_TOKEN_TTL + 1)
        before = self.state()
        refused = {}
        for label, method, path, body in (("read", "GET", read, None),
                                          ("plan", "POST", self.run.app_path(app) + "/releases/rollback/plan",
                                           {"baseGeneration": 1, "placementRef": self.run.apps[app]["placement"]})):
            reply = self.run.rest.call(method, path, token, body, {"Idempotency-Key": key()} if body else None)
            check(reply.status == 401 and isinstance(reply.body, dict) and reply.body.get("code") == "E-AUTH-001",
                  f"만료된 AI 토큰 {label} 응답 HTTP {reply.status}")
            refused[label] = {"status": reply.status, "code": reply.body["code"]}
        after = self.state()
        check(all(after[name] == before[name] for name in ("plans", "operations", "generation")),
              f"만료된 AI 토큰 요청이 행을 남김 {before} → {after}")
        self.steps["stored-time"] = {"planExpiryMoved": dict(tampered, audit=denial), "tokenExpired": refused,
                                     "auditDelta": after["auditEvents"] - before["auditEvents"], "moved": clock.moves}

    def run_all(self):
        baseline = self.planned()
        self.accepted = self.run.expect(self.apply(baseline, key()), 202, "기준 적용").body["metadata"]["uid"]
        self.restart_database(kill=False)
        self.restart_database(kill=True)
        self.exhaustion()
        self.contention()
        self.mid_transaction()
        self.crash("crash-before-commit", "hold-commit")
        self.crash("crash-after-commit", "hold-reply")
        self.network()
        self.stored_time()
        return {"accepted": self.accepted, "steps": self.steps, "apiStarts": self.api.generation,
                "proxyConnections": self.proxy.accepted}


def postgres_faults(bin_dir, box, env, evidence, gate):
    """chaos-postgres: CH-08 plus the API slices of CH-01 and CH-10."""
    started = time.monotonic()
    home = box / "home"
    home.mkdir(mode=0o700)
    with control_plane(bin_dir, box, env, evidence, "chaos-postgres") as (fixture, ready), Cleanup() as cleanup:
        database = PostgresContainer(gate, ready["postgres"])
        proxy = FaultProxy(ready["postgres"], postgres=True)
        cleanup.defer(proxy.close)
        run = Journey(bin_dir, home, ready, fixture)
        api = api_process(bin_dir, env, ready, evidence, "chaos-postgres", run.scanner)
        cleanup.defer(api.abort)
        fixture.ask("route", address=proxy.address)
        api.start()
        run.bootstrap(chaos=12)
        faults = PostgresFaults(run, fixture, proxy, database, api, gate)
        cleanup.defer(write_steps, evidence / "chaos-postgres-steps.json", faults.steps)
        report = faults.run_all()
        api.stop()
    report["elapsed_s"] = round(time.monotonic() - started, 1)
    return report


class Webhooks:
    """The public GitHub receiver over loopback HTTP, signed with the hook's secret, which the worker-side verifier holds."""

    def __init__(self, port, hook):
        self.port, self.hook = port, hook
        self.secret = secrets.token_hex(32).encode()

    def body(self, sha):
        return json.dumps({"ref": "refs/heads/main", "after": sha, "repository": {"id": 13},
                           "installation": {"id": 12}}).encode()

    def post(self, delivery, body, *, event="push", signature=None, content_type="application/json", hook=None, key=None):
        mac = hmac.new(key or self.secret, body, hashlib.sha256).hexdigest()
        headers = {"Content-Type": content_type, "X-GitHub-Event": event, "X-GitHub-Delivery": delivery,
                   "X-Hub-Signature-256": signature or "sha256=" + mac}
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        try:
            connection.request("POST", f"/api/v1/hooks/github/{hook or self.hook}", body=body, headers=headers)
            response = connection.getresponse()
            data = response.read(1 << 16)
        finally:
            connection.close()
        return response.status, json.loads(data) if data else None

    def oversized(self, delivery):
        """Declare a body above 1 MiB and send none: the receiver has to refuse from the length alone."""
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        try:
            connection.putrequest("POST", f"/api/v1/hooks/github/{self.hook}")
            for name, value in (("Content-Type", "application/json"), ("X-GitHub-Event", "push"),
                                ("X-GitHub-Delivery", delivery), ("X-Hub-Signature-256", "sha256=" + "0" * 64),
                                ("Content-Length", str((1 << 20) + 1))):
                connection.putheader(name, value)
            connection.endheaders()
            response = connection.getresponse()
            data = response.read(1 << 16)
        finally:
            connection.close()
        return response.status, json.loads(data) if data else None


class IntakePeer:
    """The worker side of the head-admission IPC, run in a container as a second UID the API accepts as its peer."""

    def __init__(self, test_binary, shared, uid, gate):
        self.test_binary, self.shared, self.uid, self.gate = test_binary, shared, uid, gate
        self.image = pinned_image("busybox")
        self.runs = 0

    def run(self, steps, concurrent=False):
        """Runs lookup steps (begin, or complete under a fence) in one peer process and returns one outcome each."""
        self.runs += 1
        name = "cn-r6c-intake-" + secrets.token_hex(6)
        argv = ["docker", "run", "--rm", "-i", "--name", name, "--label", f"{GATE_LABEL}={self.gate}",
                "--label", f"{RUN_LABEL}={name}", "--network", "none", "--cap-drop", "ALL",
                "--security-opt", "no-new-privileges", "--user", f"{self.uid}:{self.uid}", "--group-add", str(os.getegid()),
                "--volume", f"{self.shared}:/fixture:ro", "--volume", f"{self.test_binary}:/probe:ro",
                "--env", "CN_E2E_INTAKE_SOCKET=/fixture/socket/github-intake.sock",
                "--env", f"CN_E2E_INTAKE_API_UID={os.geteuid()}", "--entrypoint", "/probe", self.image,
                "-test.run=^TestGitHubIntakePeer$", "-test.timeout=60s"]
        result = subprocess.run(argv, input=json.dumps({"steps": steps, "concurrent": concurrent}).encode(),
                                capture_output=True, timeout=180, check=False)
        check(result.returncode == 0, f"intake 피어 실패: {result.stderr.decode(errors='replace')[-400:]}")
        outcomes = json.loads(result.stdout.splitlines()[0])
        check(len(outcomes) == len(steps) and not any(outcome.get("error") for outcome in outcomes),
              f"intake 단계 오류 {outcomes}")
        return outcomes


class VerifyPeer:
    """The worker side of webhook signature verification at receipt.

    TestGitHubVerifyPeer from the e2e test binary serves the product's VerifyIngress on the verification socket as the
    worker UID, holding the hook's secret version from its first input line, and answers only the API's UID. It runs in
    the pinned PostgreSQL image, which has the C library and gosu. The harness creates the socket directory with mode 2750
    while it owns it; root in the container hands it to the worker UID and the API's group, so the API reaches the socket
    through the group as it reaches a production worker's. Closing the input stops the peer, which then reports what it
    verified.
    """

    def __init__(self, test_binary, directory, uid, gate, log):
        directory.mkdir(mode=0o750)
        directory.chmod(0o2750)
        self.directory, self.socket, self.gate, self.log = directory, directory / "github-verify.sock", gate, log
        self.name = "cn-r6c-verify-" + secrets.token_hex(6)
        self.argv = ["docker", "run", "--rm", "-i", "--pull=never", "--name", self.name, "--label", f"{GATE_LABEL}={gate}",
                     "--label", f"{RUN_LABEL}={self.name}", "--network", "none", "--cap-drop", "ALL", "--cap-add", "CHOWN",
                     "--cap-add", "SETUID", "--cap-add", "SETGID", "--security-opt", "no-new-privileges",
                     "--env", f"CN_E2E_VERIFY_API_UID={os.geteuid()}", "--volume", f"{directory}:/verify",
                     "--volume", f"{test_binary}:/probe:ro", "--entrypoint", "/bin/sh", pinned_image("postgres"), "-ec",
                     'chown "$1:$2" /verify && exec gosu "$1:$2" /probe -test.run \'^TestGitHubVerifyPeer$\' -test.timeout=30m',
                     "verify-peer", str(uid), str(os.getegid())]
        self.process = None

    def start(self, bindings, timeout=120):
        """Hand the peer its secret bindings and wait for its ready line."""
        with self.log.open("ab") as log:
            self.process = subprocess.Popen(self.argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log)
        self.wire = Wire(self.process.stdout)
        self.process.stdin.write(json.dumps(bindings).encode() + b"\n")
        self.process.stdin.flush()
        line = self.wire.line(timeout=timeout)
        check(json.loads(line) == {"ready": True}, f"검증 피어 준비 줄이 아님 {line[:80]!r}")

    def stop(self):
        """Close the input; the peer stops serving, removes its socket and prints its counts."""
        self.process.stdin.close()
        self.process.stdin = None
        counts = json.loads(self.wire.line(timeout=60))
        code = self.process.wait(timeout=60)
        check(code == 0, f"검증 피어 종료 코드 {code}")
        self.process = None
        return counts

    def abort(self):
        """After a failure: remove the container and take the socket directory back from the worker UID."""
        if self.process is None:
            return
        docker("rm", "--force", self.name)
        self.process.wait(timeout=60)
        self.process = None
        name = "cn-r6c-chown-" + secrets.token_hex(6)
        docker("run", "--rm", "--name", name, "--label", f"{GATE_LABEL}={self.gate}", "--label", f"{RUN_LABEL}={name}",
               "--network", "none", "--user", "0:0", "--cap-drop", "ALL", "--cap-add", "CHOWN", "--cap-add", "DAC_READ_SEARCH",
               "--security-opt", "no-new-privileges", "--volume", f"{self.directory}:/verify", pinned_image("busybox"),
               "chown", "-R", f"{os.geteuid()}:{os.getegid()}", "/verify")


def free_port():
    with socket.create_server(("127.0.0.1", 0)) as probe:
        return probe.getsockname()[1]


class GitHubBoundary:
    """CH-12 at the API: webhook receipt (loss, duplicates, order, crash) and transition admission over the IPC."""

    def __init__(self, run, fixture, api, webhooks, peer, source):
        self.run, self.fixture, self.api, self.webhooks, self.peer, self.source = run, fixture, api, webhooks, peer, source
        self.steps = {}
        # Signature checks the worker-side verifier must have answered: every delivery that passes the request checks
        # and names a known hook is verified at receipt, duplicates included.
        self.verified = Counter(valid=0, invalid=0, failed=0)

    def github(self):
        return self.fixture.ask("github")

    def delivered(self, delivery, sha, deduplicated, what):
        self.verified["valid"] += 1
        status, body = self.webhooks.post(delivery, self.webhooks.body(sha))
        check(status == 202 and body == {"deduplicated": deduplicated, "deliveryId": delivery},
              f"{what}: 수신 응답 {status} {body}")

    def receipt(self):
        first = str(uuid.uuid4())
        self.delivered(first, "a" * 40, False, "첫 웹훅")
        self.delivered(first, "a" * 40, True, "같은 웹훅 재전달")
        burst, statuses = str(uuid.uuid4()), []
        body = self.webhooks.body("b" * 40)

        def send():
            statuses.append(self.webhooks.post(burst, body))

        threads = [threading.Thread(target=send) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(60)
        # The receiver serves four deliveries at a time and refuses the others at once with 429 E-AUTH-004 (R4V-004), so
        # how many are served depends on timing; a refused one reaches neither verification nor storage. Of those served,
        # exactly one stores the delivery and the rest are told it is a duplicate.
        served = [reply for status, reply in statuses if status == 202]
        limited = [reply for status, reply in statuses if status == 429 and reply and reply.get("code") == "E-AUTH-004"]
        fresh = {"deduplicated": False, "deliveryId": burst}
        check(len(served) + len(limited) == 8 and served.count(fresh) == 1
              and all(reply in (fresh, {"deduplicated": True, "deliveryId": burst}) for reply in served),
              f"동시 중복 웹훅 8건: 202와 429 E-AUTH-004만 오고 새 수신은 하나여야 함 {statuses}")
        self.verified["valid"] += len(served)
        later, earlier = str(uuid.uuid4()), str(uuid.uuid4())
        self.delivered(later, "c" * 40, False, "나중 웹훅 선도착")
        self.delivered(earlier, "a" * 40, False, "이전 웹훅 후도착")
        state = self.github()
        check(all(state["deliveries"].get(delivery) == 1 for delivery in (first, burst, later, earlier)),
              f"수신 기록 수 불일치 {state['deliveries']}")
        check(state["transitions"] == [] and state["triggered"] == 0 and state["processed"] == 0,
              "API 수신만으로 전이·작업·처리 표시가 생김")
        self.steps["receipt"] = {"deliveries": len(state["deliveries"]), "burst": len(statuses), "burstServed": len(served)}
        return first

    def rejected(self):
        """Malformed deliveries, and a well-formed one signed with a key the attacker chose, are refused before anything is
        stored."""
        before = self.github()["deliveries"]
        body = self.webhooks.body("d" * 40)
        cases = {
            "forged-signature": (dict(key=b"attacker-chosen-webhook-secret"), 403, "E-AUTH-002"),
            "unsupported-event": (dict(event="issues"), 400, "E-REQ-001"),
            "malformed-signature": (dict(signature="sha256=" + "Z" * 64), 400, "E-REQ-001"),
            "unknown-hook": (dict(hook=str(uuid.uuid4())), 404, "E-RES-001"),
            "wrong-media-type": (dict(content_type="text/plain"), 415, "E-REQ-004"),
        }
        outcomes = {}
        for label, (options, status, code) in cases.items():
            got, reply = self.webhooks.post(str(uuid.uuid4()), body, **options)
            check(got == status and reply.get("code") == code, f"{label}: {got} {reply}")
            outcomes[label] = code
        self.verified["invalid"] += 1
        got, reply = self.webhooks.oversized(str(uuid.uuid4()))
        check(got == 413 and reply.get("code") == "E-REQ-003", f"1MiB 초과 본문 {got} {reply}")
        outcomes["oversize"] = "E-REQ-003"
        check(self.github()["deliveries"] == before, "거부된 웹훅이 기록을 남김")
        self.steps["rejected"] = outcomes

    def crash(self, first):
        """A SIGKILL after receipt loses nothing and the restarted API still recognizes the delivery."""
        before = self.github()["deliveries"]
        self.api.kill()
        self.api.start()
        self.delivered(first, "a" * 40, True, "크래시 뒤 재전달")
        check(self.github()["deliveries"] == before, "크래시 뒤 수신 기록 변화")
        self.steps["crash"] = {"apiStarts": self.api.generation}

    def step(self, op, **fields):
        return {"op": op, "org": self.source["org"], "source": self.source["source"], "ref": "refs/heads/main", **fields}

    def begin(self, label):
        (outcome,) = self.peer.run([self.step("begin")])
        check(outcome["fence"] > 0, f"{label}: 조회 펜스를 받지 못함 {outcome}")
        return outcome

    def complete(self, label, fence, sha="", accepted=True, admitted=False, again=False, **fields):
        """Completes a lookup under fence; again means the API asks the holder for one more lookup (the next fence)."""
        if sha:
            fields.setdefault("etag", etag(sha))
        (outcome,) = self.peer.run([self.step("complete", fence=fence, sha=sha, **fields)])
        check(outcome["accepted"] == accepted and outcome["admitted"] == admitted
              and (outcome["fence"] == fence + 1 if again else outcome["fence"] == 0),
              f"{label}: 펜스 {fence} 완료 결과 {outcome} (기대 accepted={accepted}, admitted={admitted}, again={again})")
        return outcome

    def settled(self, label, transitions, head, triggered):
        state = self.github()
        check(len(state["transitions"]) == transitions and state["headNumber"] == transitions and state["head"] == head
              and state["triggered"] == triggered,
              f"{label}: 전이 {len(state['transitions'])}/{transitions}, head {state['head'][:7]}, 작업 {state['triggered']}")
        self.steps[label] = {"transitions": transitions, "triggered": triggered}
        return state

    def looked(self, label, sha, transitions, admitted, *, triggered=None, **fields):
        """One whole lookup: begin, then complete under the fence it was given."""
        self.complete(label, self.begin(label)["fence"], sha, admitted=admitted, **fields)
        return self.settled(label, transitions, sha, transitions if triggered is None else triggered)

    def cancel_triggered_fixture(self, transition):
        self.fixture.ask("cancelTriggeredFixture", id=self.source["source"], transition=transition)

    def transitions(self):
        a, b, c, d = "1" * 40, "2" * 40, "3" * 40, "4" * 40
        self.looked("lost-webhook-poll", a, 1, True)
        self.looked("same-head-again", a, 1, False)
        begun = self.begin("not-modified")
        check(begun["etag"] == etag(a), f"not-modified: 조회 시작이 저장된 ETag를 주지 않음 {begun}")
        self.complete("not-modified", begun["fence"], etag=begun["etag"], notModified=True)
        self.settled("not-modified", 1, a, 1)
        hooked = str(uuid.uuid4())
        state = self.looked("move-to-b", b, 2, True, triggered=1, delivery=hooked)
        check(state["transitions"][-1]["delivery"] == hooked, "웹훅 관측의 전달 ID가 전이에 남지 않음")
        check(state["deferredTransition"] == 2, "진행 중인 빌드가 있는 앱의 두 번째 전이가 미뤄지지 않음")
        self.steps["move-to-b"]["deferredTransition"] = state["deferredTransition"]
        self.cancel_triggered_fixture(1)
        state = self.looked("retry-deferred-b", b, 2, False)
        check(state["deferredTransition"] == 0, "미룬 빌드 재접수 뒤에도 미룸 행이 남음")
        self.cancel_triggered_fixture(2)
        self.looked("back-to-a", a, 3, True)
        self.cancel_triggered_fixture(3)
        self.race(c)
        self.stale(b, c)
        self.cancel_triggered_fixture(4)
        return self.late_answer(c, d)

    def race(self, c):
        """A webhook lookup and a poll begin together: one holds the fence and the other only marks that the branch
        must be looked up again, so the holder looks once more before the lookup ends."""
        outcomes = self.peer.run([self.step("begin"), self.step("begin")], concurrent=True)
        holders = [outcome["fence"] for outcome in outcomes if outcome["fence"]]
        check(len(holders) == 1, f"webhook-poll-race: 동시 조회 시작 결과 {outcomes}")
        again = self.complete("webhook-poll-race", holders[0], c, admitted=True, again=True, delivery=str(uuid.uuid4()))
        self.complete("webhook-poll-race", again["fence"], c)
        self.settled("webhook-poll-race", 4, c, 4)

    def stale(self, b, c):
        """An answer under a fence that is no longer current is dropped; the holder's own answer ends the lookup."""
        fence = self.begin("stale-lookup")["fence"]
        self.complete("stale-lookup", fence - 1, b, accepted=False)
        self.complete("stale-lookup", fence, c)
        self.settled("stale-lookup", 4, c, 4)

    def late_answer(self, c, d):
        """QA16-005 order: a lookup that starts while another is live gets no fence of its own. The holder's answer is
        admitted and it looks again; an older head arriving late under the finished fence is discarded."""
        first = self.begin("qa16-005-order")["fence"]
        (joined,) = self.peer.run([self.step("begin")])
        check(joined["fence"] == 0, f"qa16-005-order: 진행 중인 조회 옆에서 새 펜스 발급 {joined}")
        again = self.complete("qa16-005-order", first, d, admitted=True, again=True)
        self.complete("qa16-005-order", first, c, accepted=False)
        self.complete("qa16-005-order", again["fence"], d)
        state = self.settled("qa16-005-order", 5, d, 5)
        return {"transitions": len(state["transitions"]), "head": state["head"][:7], "spuriousTransition": state["head"] == c}


def etag(sha):
    return f'"{sha[:12]}"'


def github_intake(bin_dir, box, env, evidence, gate):
    """chaos-github: CH-12 receipt and admission through the shipped API processes."""
    started = time.monotonic()
    home = box / "home"
    home.mkdir(mode=0o700)
    with control_plane(bin_dir, box, env, evidence, "chaos-github") as (fixture, ready), Cleanup() as cleanup:
        run = Journey(bin_dir, home, ready, fixture)
        api = api_process(bin_dir, env, ready, evidence, "chaos-github", run.scanner)
        cleanup.defer(api.abort)
        api.start()
        run.bootstrap()
        api.stop()
        source = fixture.ask("githubSource")
        shared = box / "intake"
        shared.mkdir()
        shared.chmod(0o755)
        sockets = shared / "socket"
        sockets.mkdir()
        sockets.chmod(0o2750)
        worker = 21001 if os.geteuid() != 21001 else 21002
        port = free_port()
        webhooks = Webhooks(port, source["hook"])
        run.scanner.add(webhooks.secret.decode())
        verifier = VerifyPeer(bin_dir / "e2e.test", box / "verify", worker, gate, evidence / "chaos-github-verify.log")
        cleanup.defer(verifier.abort)
        verifier.start([{"organization": source["org"], "version": source["hookVersion"], "key": webhooks.secret.decode()}])
        api.env.update(CODENAME_WEBHOOK_ADDRESS=f"127.0.0.1:{port}", CODENAME_GITHUB_WORKER_UID=str(worker),
                       CODENAME_GITHUB_INTAKE_SOCKET=str(sockets / "github-intake.sock"),
                       CODENAME_GITHUB_VERIFY_SOCKET=str(verifier.socket))
        api.start()
        boundary = GitHubBoundary(run, fixture, api, webhooks, IntakePeer(bin_dir / "e2e.test", shared, worker, gate), source)
        # Every API process starts its own webhook limiter, and one peer gets a burst of 16 refilled at one per second
        # (R4V-004). Receipt sends at most 12 deliveries; the crash restarts the API, and the 7 deliveries after it fit
        # the new process's burst, so no reply depends on how fast tokens come back.
        first = boundary.receipt()
        boundary.crash(first)
        boundary.rejected()
        fence = boundary.transitions()
        api.stop()
        counts = verifier.stop()
        run.scanner.clean((evidence / "chaos-github-verify.log").read_bytes(), "검증 피어 로그")
        check(counts == dict(boundary.verified), f"검증 피어 판정 수 {counts}, 예상 {dict(boundary.verified)}")
    return {"steps": boundary.steps, "fence": fence, "peerRuns": boundary.peer.runs, "verifier": counts,
            "elapsed_s": round(time.monotonic() - started, 1)}


STORAGE_UID = 21002


def storage_subnet():
    """A /29 in 11.88.0.0/16 for the storage relay: egress dials public addresses only, and runs must not collide."""
    third, fourth = secrets.randbelow(256), secrets.randbelow(32) * 8
    return f"11.88.{third}.{fourth}/29", f"11.88.{third}.{fourth + 1}"


def instant(value):
    return datetime.fromisoformat(value)


def ownership(gate, files, probe, script, *capabilities):
    """Run one ownership change as root with only the named capabilities, as an installer would for a service UID."""
    name = "cn-r6c-chown-" + secrets.token_hex(6)
    granted = [arg for capability in capabilities for arg in ("--cap-add", capability)]
    docker("run", "--rm", "--name", name, "--label", f"{GATE_LABEL}={gate}", "--label", f"{RUN_LABEL}={name}",
           "--network", "none", "--user", "0:0", "--cap-drop", "ALL", *granted, "--security-opt", "no-new-privileges",
           "--volume", f"{files}:/worker", "--volume", f"{probe}:/probe", pinned_image("busybox"), "sh", "-c", script)


def hand_over(gate, files, probe, uid):
    """The worker UID owns its key files, DSN and probe socket directory; the API reaches the socket through the group.

    The harness sets the directory's mode (2750) while it still owns it: chown keeps a directory's setgid bit, but a
    chmod from a root outside the API's group would clear it.
    """
    ownership(gate, files, probe, f"chown {uid}:{uid} /worker/secret-master-key /worker/secret-keys.json /worker/worker.dsn /worker/server.json && "
                                  f"chown {uid}:{os.getegid()} /probe", "CHOWN")
    info = os.stat(probe)
    check(info.st_uid == uid and info.st_mode & 0o7777 == 0o2750, f"worker 소켓 디렉터리 인계 실패 ({oct(info.st_mode)})")


def hand_back(gate, files, probe):
    """Return both directories to the harness; walking the worker's 2750 directory needs DAC_READ_SEARCH."""
    ownership(gate, files, probe, f"chown -R {os.geteuid()}:{os.getegid()} /worker /probe", "CHOWN", "DAC_READ_SEARCH")


class BackupWorker:
    """The shipped worker and backup probe run under their own UID in a minimal container on the host network.

    The API accepts the probe socket only from this UID and the worker answers only the API's UID, as in production.
    """

    def __init__(self, binary, files, probe, uid, gate, evidence):
        self.name = "cn-r6c-worker-" + secrets.token_hex(6)
        self.socket, self.evidence = probe / "backup.sock", evidence
        self.run = ["run", "--detach", "--name", self.name, "--label", f"{GATE_LABEL}={gate}",
                    "--label", f"{RUN_LABEL}={self.name}", "--network", "host", "--user", f"{uid}:{uid}",
                    "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--read-only",
                    "--volume", f"{binary}:/codename-server:ro", "--volume", f"{files}:/worker:ro",
                    "--volume", f"{probe}:/probe", "--env", "CODENAME_ROLE_CONFIG=/worker/server.json",
                    "--env", "CODENAME_SECRET_MASTER_KEY_FILE=/worker/secret-master-key",
                    "--env", "CODENAME_SECRET_KEYS_FILE=/worker/secret-keys.json",
                    "--env", "CODENAME_BACKUP_PROBE_SOCKET=/probe/backup.sock",
                    "--env", f"CODENAME_BACKUP_API_UID={os.geteuid()}", "--env", "SSL_CERT_FILE=/worker/s3-ca.pem",
                    "--entrypoint", "/codename-server", pinned_image("busybox"), "--role", "worker"]
        self.created = False
        self.starts = 0

    def start(self, timeout=60):
        if self.created:
            docker("start", self.name)
        else:
            # Marked first: a run that fails after creating the container still leaves one for remove().
            self.created = True
            docker(*self.run)
        self.starts += 1
        wait_for_socket(self.socket, timeout)

    def stop(self):
        docker("stop", "--time", "30", self.name)
        state = docker("inspect", "--format", "{{.State.Running}} {{.State.ExitCode}}", self.name)
        check(state == "false 0", f"worker 정상 종료 실패 ({state})")
        # A socket left behind would make the next start look ready before it listens.
        check(not os.path.lexists(self.socket), "정지한 worker가 프로브 소켓을 남김")

    def remove(self, scanner):
        if not self.created:
            return
        logs = subprocess.run(["docker", "logs", self.name], capture_output=True, timeout=60, check=False)
        docker("rm", "--force", self.name)  # also succeeds when the run never created the container
        self.created = False
        if logs.returncode == 0:
            text = logs.stdout + logs.stderr
            (self.evidence / "chaos-backup-worker.log").write_bytes(text)
            scanner.clean(text, "worker 로그")


class StorageFaults:
    """CH-20 slice: destination verification through the shipped API and worker while the storage path fails.

    The worker relays storage traffic through FaultProxy (public relay address) → TlsTerminator → MinIO. A failed
    probe must say so and must not replace the destination's last successful check.
    """

    def __init__(self, run, relay, worker, destination):
        self.run, self.relay, self.worker = run, relay, worker
        self.path = "/api/v1/backup-destinations/" + destination
        self.steps = {}

    def verify(self):
        started = time.monotonic()
        reply = self.run.rest.call("POST", self.path + "/verify", self.run.human, {}, timeout=30)
        return reply, round(time.monotonic() - started, 2)

    def last_success(self):
        value = self.run.expect(self.run.rest.call("GET", self.path, self.run.human), 200, "백업 대상 조회").body.get("checkedAt")
        return value and instant(value)

    def condition(self, reply, label):
        body = self.run.expect(reply, 200, label).body
        conditions = body.get("conditions") or []
        check(len(conditions) == 1 and conditions[0].get("type") == "StorageAccess", f"{label}: StorageAccess 조건 누락")
        return conditions[0]["status"], conditions[0]["reason"], instant(body["checkedAt"])

    def reachable(self, label):
        reply, elapsed = self.verify()
        status, reason, checked = self.condition(reply, label)
        check((status, reason) == ("True", "ReadWriteVerified"), f"{label}: 저장소 검증 실패 ({status} {reason})")
        check(self.last_success() == checked, f"{label}: 성공한 검증 시각이 대상에 기록되지 않음")
        self.steps[label] = {"status": status, "reason": reason, "elapsedS": elapsed}
        return checked

    def unreachable(self, label, last, reply=None, elapsed=None):
        if reply is None:
            reply, elapsed = self.verify()
        status, reason, _ = self.condition(reply, label)
        check((status, reason) == ("False", "ReadWriteProbeFailed"), f"{label}: 저장소 장애가 실패로 보고되지 않음 ({status} {reason})")
        check(self.last_success() == last, f"{label}: 실패한 검증이 마지막 성공 시각을 바꿈")
        self.steps[label] = {"status": status, "reason": reason, "elapsedS": elapsed}

    def unavailable(self, label, last, reply=None, elapsed=None):
        if reply is None:
            reply, elapsed = self.verify()
        refused = failure(reply, label)
        check(refused["status"] == 503 and refused["code"] == "E-PLATFORM-002" and refused["retryAfter"] == "1",
              f"{label}: 일시적 가용성 503이 아님 {refused}")
        check(self.last_success() == last, f"{label}: 마지막 성공 시각이 바뀜")
        self.steps[label] = dict(refused, elapsedS=elapsed)

    def run_all(self):
        first = self.reachable("baseline")
        self.relay.fault("refuse")
        try:
            self.unreachable("storage-refused", first)
        finally:
            self.relay.fault(None)
        cut = self.relay.arm_record(2, "truncate")
        self.unreachable("upload-cut", first)
        check(cut.fired.is_set(), "업로드 도중 절단이 발동하지 않음")
        # Storage that accepts the request and stops answering outlasts the 5 s API-worker call budget.
        stall = self.relay.arm_record(2, "stall")
        try:
            self.unavailable("storage-stall", first)
            check(stall.fired.is_set(), "요청 정지가 발동하지 않음")
        finally:
            self.relay.release()
        # Before TLS the 4 s handshake bound ends the probe, 1 s inside the call budget: under load the call budget can
        # end first. Both answers are safe (no success, last success kept), so either is accepted and recorded.
        self.relay.fault("blackhole")
        try:
            reply, elapsed = self.verify()
        finally:
            self.relay.fault(None)
        if reply.status == 200:
            self.unreachable("storage-blackhole", first, reply, elapsed)
        else:
            self.unavailable("storage-blackhole", first, reply, elapsed)
        self.worker.stop()
        try:
            self.unavailable("worker-stopped", first)
        finally:
            self.worker.start()
        second = self.reachable("worker-restarted")
        check(second > first, "재시작 뒤 검증 시각이 앞으로 가지 않음")
        return {"steps": self.steps, "relayConnections": self.relay.accepted, "workerStarts": self.worker.starts}


def backup_storage(bin_dir, box, env, evidence, gate):
    """chaos-backup: the CH-20 storage slice through the shipped API and worker roles."""
    started = time.monotonic()
    home = box / "home"
    home.mkdir(mode=0o700)
    files, probe = box / "worker", box / "probe"
    with control_plane(bin_dir, box, env, evidence, "chaos-backup") as (fixture, ready), Cleanup() as cleanup:
        run = Journey(bin_dir, home, ready, fixture)
        api = api_process(bin_dir, env, ready, evidence, "chaos-backup", run.scanner)
        cleanup.defer(api.abort)
        api.start()
        run.bootstrap()
        api.stop()
        subnet, gateway = storage_subnet()
        network = DisposableNetwork(gate, subnet=subnet, gateway=gateway)
        cleanup.defer(network.remove)
        # The destination names the relay, so the relay listens before the fixture writes the destination.
        relay = FaultProxy(None, records=True, host=gateway)
        cleanup.defer(relay.close)
        files.mkdir()
        files.chmod(0o755)
        probe.mkdir()
        probe.chmod(0o2750)
        storage = fixture.ask("backupStorage", address=relay.address, directory=str(files))
        terminator = TlsTerminator(storage["s3"], storage["files"]["certificate"], storage["files"]["privateKey"])
        cleanup.defer(terminator.close)
        relay.retarget(terminator.address)
        # Deferred first so it runs after the worker container is gone, and even if the hand-over stops halfway.
        cleanup.defer(hand_back, gate, files, probe)
        role = {"Installation": ready["installation"], "DatabaseDSNFile": "/worker/worker.dsn",
                "WorkerPrincipal": ready["installation"], "WorkerSocket": {"Path": "/probe/signer.sock", "PeerUID": os.geteuid()}}
        with open(files / "server.json", "x", opener=lambda path, flags: os.open(path, flags, 0o600)) as config:
            json.dump(role, config)
        hand_over(gate, files, probe, STORAGE_UID)
        worker = BackupWorker(bin_dir / "codename-server", files, probe, STORAGE_UID, gate, evidence)
        cleanup.defer(worker.remove, run.scanner)
        worker.start()
        api.env.update(CODENAME_BACKUP_PROBE_SOCKET=str(probe / "backup.sock"), CODENAME_BACKUP_WORKER_UID=str(STORAGE_UID))
        api.start()
        faults = StorageFaults(run, relay, worker, storage["destination"])
        cleanup.defer(write_steps, evidence / "chaos-backup-steps.json", faults.steps)
        report = faults.run_all()
        api.stop()
    report["elapsed_s"] = round(time.monotonic() - started, 1)
    return report
