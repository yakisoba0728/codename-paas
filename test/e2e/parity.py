"""E2E-25: the shipped API, CLI and MCP processes against one PostgreSQL-backed control plane.

The Go fixture TestServeControlPlane owns PostgreSQL, the schema and every digest that must match the
server's canonical encoding. This module starts the real processes and compares the three surfaces.
"""

import base64
from collections import Counter, namedtuple
import hashlib
import hmac
import http.client
import json
import secrets
import signal
import socket
import ssl
import subprocess
import threading
import time
from urllib.parse import parse_qs, urlparse
import uuid

from process import Wire, check

ACCOUNT = "e2e-owner@example.test"
REVIEW_SOURCE = "deployment-review"
AI_SCOPES = ["operations:read", "releases:read", "releases:write"]
STALE_MATCH = '"sha256:' + "0" * 64 + '"'
Reply = namedtuple("Reply", "status body request_id retry_after", defaults=(None,))
SURFACES = ("rest", "cli", "mcp")


def key():
    return secrets.token_hex(16)


def allowed(action):
    """Accepted tenant actions are written to audit_events."""
    return ("events", action, "allowed", None)


def refused(action, code):
    """Plan-service denials are written to installation_audit with the problem code."""
    return ("installation", action, "denied", code)


REVIEWED = allowed("getChangePlan")


def until(deadline):
    """Block until the wall clock reaches a server-defined acceptance instant."""
    while (remaining := deadline - time.time()) > 0:
        time.sleep(remaining)


class Authenticator:
    """RFC 6238 codes for steps the server accepts: one step around now and above the last accepted step."""

    PERIOD = 30

    def __init__(self, secret):
        self.key = base64.b32decode(secret + "=" * (-len(secret) % 8))
        self.last = 0
        self.steps = []

    def code(self):
        now = time.time()
        step = max(self.last + 1, int(now // self.PERIOD) - 1)
        if (step + 2) * self.PERIOD - now < 10:
            step += 1
        until((step - 1) * self.PERIOD)
        self.last = step
        self.steps.append(step)
        mac = hmac.new(self.key, step.to_bytes(8, "big"), hashlib.sha1).digest()
        offset = mac[-1] & 15
        return f"{(int.from_bytes(mac[offset:offset + 4], 'big') & 0x7FFFFFFF) % 1_000_000:06d}"


class Drain:
    """Collect a pipe in the background and signal the first record that satisfies `ready`."""

    def __init__(self, stream, ready=None):
        self.lines = []
        self.event = threading.Event()
        self.ready = ready
        self.thread = threading.Thread(target=self.run, args=(stream,), daemon=True)
        self.thread.start()

    def run(self, stream):
        for line in stream:
            self.lines.append(line)
            if self.ready and not self.event.is_set() and self.ready(line):
                self.event.set()
        self.event.set()

    def text(self):
        self.thread.join(timeout=10)
        return b"".join(self.lines)


def api_started(line):
    try:
        record = json.loads(line)
    except ValueError:
        return False
    return record.get("component") == "api" and record.get("phase") == "started"


class Scanner:
    def __init__(self):
        self.secrets = []

    def add(self, *values):
        self.secrets.extend(value for value in values if value)

    def clean(self, data, where):
        if isinstance(data, str):
            data = data.encode()
        leaked = [index for index, value in enumerate(self.secrets) if value.encode() in data]
        check(not leaked, f"{where}: 합성 비밀 {len(leaked)}건 노출")


class UnixConnection(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("unix.invalid", timeout=10)
        self.socket_path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.socket_path)


class Rest:
    def __init__(self, origin, ca, scanner):
        host, _, port = origin.removeprefix("https://").rpartition(":")
        self.host, self.port = host, int(port)
        self.context = ssl.create_default_context(cafile=ca)
        self.scanner = scanner

    def call(self, method, path, token="", body=None, headers=None, socket_path=None, timeout=15):
        if socket_path:
            connection = UnixConnection(socket_path)
        else:
            connection = http.client.HTTPSConnection(self.host, self.port, timeout=timeout, context=self.context)
        sent = dict(headers or {})
        payload = None
        if body is not None:
            payload = json.dumps(body).encode()
            sent["Content-Type"] = "application/json"
        if token:
            sent["Authorization"] = "Bearer " + token
        try:
            connection.request(method, path, body=payload, headers=sent)
            response = connection.getresponse()
            data = response.read((1 << 20) + 1)
        finally:
            connection.close()
        request_id = response.getheader("X-Request-Id")
        check(len(data) <= 1 << 20 and response.getheader("Cache-Control") == "no-store" and request_id,
              f"{method} {path}: 응답 상한·헤더 계약 위반")
        self.scanner.clean(data, f"REST {method} {path}")
        return Reply(response.status, json.loads(data) if data else None, request_id, response.getheader("Retry-After"))


class CLI:
    def __init__(self, binary, env, scanner):
        self.binary, self.env, self.scanner = binary, env, scanner
        self.runs = 0

    def run(self, token, args, *, stdin=None, expected=0):
        self.runs += 1
        result = subprocess.run([self.binary, *args, "-o", "json"], env=dict(self.env, CODENAME_TOKEN=token),
                                input=stdin.encode() if stdin else None, capture_output=True, timeout=30, check=False)
        self.scanner.clean(result.stdout + result.stderr, "CLI " + " ".join(args[:2]))
        check(result.returncode == expected,
              f"CLI {' '.join(args[:2])}: 종료 {result.returncode}, 예상 {expected} ({result.stdout[:200]!r})")
        return json.loads(result.stdout)


class MCPSession:
    def __init__(self, binary, env, scanner):
        self.child = subprocess.Popen([binary, "mcp", "serve"], env=env, stdin=subprocess.PIPE,
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.stderr = Drain(self.child.stderr)
        self.wire = Wire(self.child.stdout)
        self.scanner = scanner
        self.seq = 0
        info = self.rpc("server/discover")["result"]
        check(info["_meta"]["io.modelcontextprotocol/serverInfo"]["name"] == "codename", "MCP 서버 식별자 불일치")

    def rpc(self, method, **params):
        self.seq += 1
        prefix = "io.modelcontextprotocol/"
        params["_meta"] = {prefix + "protocolVersion": "2026-07-28", prefix + "clientCapabilities": {},
                           prefix + "clientInfo": {"name": "e2e-25", "version": "1"}}
        frame = {"jsonrpc": "2.0", "id": self.seq, "method": method, "params": params}
        self.child.stdin.write(json.dumps(frame).encode() + b"\n")
        self.child.stdin.flush()
        line = self.wire.line(timeout=30)
        self.scanner.clean(line, "MCP " + method)
        reply = json.loads(line)
        check(reply.get("jsonrpc") == "2.0" and reply.get("id") == self.seq, "MCP JSON-RPC 응답 계약 불일치")
        return reply

    def tool(self, name, arguments, *, error=False):
        reply = self.rpc("tools/call", name=name, arguments=arguments)
        check("result" in reply, f"MCP {name}: JSON-RPC 오류 {reply.get('error')}")
        result = reply["result"]
        check(bool(result.get("isError")) == error, f"MCP {name}: isError={result.get('isError')} ({result})")
        return result["structuredContent"]

    def tools(self):
        names, cursor = [], ""
        while True:
            page = self.rpc("tools/list", cursor=cursor)["result"]
            names.extend(tool["name"] for tool in page["tools"])
            if not page.get("nextCursor"):
                return names
            check(page["nextCursor"] != cursor, "MCP 도구 목록 커서 정체")
            cursor = page["nextCursor"]

    def close(self):
        self.child.stdin.close()
        code = self.child.wait(timeout=10)
        text = self.stderr.text()
        self.scanner.clean(text, "MCP stderr")
        check(code == 0, f"MCP 종료 코드 {code}")


def equivalent(rest, other, tool=None, path="$"):
    """REST and CLI bodies are identical; MCP only relabels untrusted blocks with its tool name."""
    if isinstance(rest, dict) and rest.get("untrusted") is True and tool:
        check(isinstance(other, dict) and other.get("source") == tool, f"{path}: MCP 비신뢰 출처 레이블 불일치")
        rest, other = {**rest, "source": tool}, other
    if isinstance(rest, dict):
        check(isinstance(other, dict) and rest.keys() == other.keys(), f"{path}: 필드 집합 불일치")
        for name, value in rest.items():
            equivalent(value, other[name], tool, f"{path}.{name}")
    elif isinstance(rest, list):
        check(isinstance(other, list) and len(rest) == len(other), f"{path}: 목록 길이 불일치")
        for index, value in enumerate(rest):
            equivalent(value, other[index], tool, f"{path}[{index}]")
    else:
        check(rest == other, f"{path}: 값 불일치")


def same(rest, cli, mcp, tool):
    equivalent(rest, cli, None, "cli")
    equivalent(rest, mcp, tool, "mcp")


def problem(code, status, rest, cli, mcp, *, local_cli=False):
    check(rest.status == status and rest.body["code"] == code and rest.body.get("requestId") == rest.request_id,
          f"REST 문제 {rest.status}/{rest.body.get('code')}, 예상 {status}/{code}")
    check(cli["code"] == code and cli["status"] == status, f"CLI 문제 {cli.get('status')}/{cli.get('code')}")
    check(mcp["code"] == code and mcp["status"] == status, f"MCP 문제 {mcp.get('status')}/{mcp.get('code')}")
    ids = [rest.request_id, mcp["requestId"]] + ([] if local_cli else [cli["requestId"]])
    check(local_cli == ("requestId" not in cli), "CLI 로컬 선거부와 서버 요청 ID 구분 실패")
    check(len({str(uuid.UUID(value)) for value in ids}) == len(ids), "요청 추적 ID 재사용")
    return {"code": code, "status": status, "requestIds": ids}


def plan_shape(plan):
    status = plan["status"]
    diff = [(item["path"].split("/")[1], item["change"], (item.get("before") or {}).get("text"),
             (item.get("after") or {}).get("text")) for item in status["diff"]]
    return {"kind": plan["kind"], "apiVersion": plan["apiVersion"], "phase": status["phase"], "risk": status["risk"],
            "irreversible": status["irreversible"], "baseGeneration": status["baseGeneration"], "impact": status["impact"],
            "requiredApprovals": status["requiredApprovals"], "subjectKind": plan["spec"]["subjectRef"]["kind"],
            "diff": sorted(diff)}


def sources(plan):
    return {block["source"] for item in plan["status"]["diff"] for block in (item.get("before"), item.get("after")) if block}


class Journey:
    def __init__(self, bin_dir, home, ready, fixture):
        self.bin_dir, self.ready, self.fixture = bin_dir, ready, fixture
        self.scanner = Scanner()
        self.scanner.add(ready["setupToken"])
        self.rest = Rest(ready["origin"], ready["ca"], self.scanner)
        self.cli_env = {"LANG": "C.UTF-8", "HOME": str(home), "XDG_CONFIG_HOME": str(home), "CODENAME_SERVER": ready["origin"],
                        "CODENAME_CA_FILE": ready["ca"], "CODENAME_NONINTERACTIVE": "1"}
        self.cli = CLI(bin_dir / "codename", self.cli_env, self.scanner)
        self.audit_mark = self.setup_mark = 0
        self.report = {"audit": {}}

    # 공통 표면 호출

    def expect(self, reply, status, what):
        code = reply.body.get("code") if isinstance(reply.body, dict) else None
        check(reply.status == status, f"{what}: HTTP {reply.status} ({code}), 예상 {status}")
        return reply

    def human_call(self, method, path, body=None, headers=None, status=200):
        return self.expect(self.rest.call(method, path, self.human, body, headers), status, f"{method} {path}").body

    def app_path(self, name):
        app = self.apps[name]
        return (f"/api/v1/organizations/{self.org}/projects/{app['project']}/environments/{app['environment']}"
                f"/applications/{app['id']}")

    def cli_scope(self, name):
        app = self.apps[name]
        return ["--org-id", self.org, "--project-id", app["project"], "--environment-id", app["environment"], "--app-id", app["id"]]

    def mcp_scope(self, name, **extra):
        app = self.apps[name]
        return {"orgId": self.org, "projectId": app["project"], "environmentId": app["environment"], "appId": app["id"], **extra}

    def mcp(self, token):
        return MCPSession(self.bin_dir / "codename", dict(self.cli_env, CODENAME_TOKEN=token), self.scanner)

    def audit_since(self):
        """Return tenant and installation audit rows added since the previous call as (table, action, result, code)."""
        reply = self.fixture.ask("audit", after=self.audit_mark, afterInstallation=self.setup_mark)
        if reply["events"]:
            self.audit_mark = reply["events"][-1]["id"]
        if reply["installation"]:
            self.setup_mark = reply["installation"][-1]["id"]
        return [(table, event["action"], event["result"], json.loads(event["fields"]).get("code"))
                for table in ("events", "installation") for event in reply[table]]

    def audited(self, label, surfaces, expect=None):
        """Run one action per surface and require the exact audit rows each surface added.

        expect is one row list for every surface or a per-surface map; None records the rows as evidence only.
        """
        self.audit_since()
        results, rows = {}, {}
        for surface, run in surfaces.items():
            results[surface] = run()
            rows[surface] = Counter(self.audit_since())
        self.report["audit"][label] = {surface: sorted(map(list, counter.elements())) for surface, counter in rows.items()}
        for surface in surfaces if expect is not None else ():
            wanted = Counter(expect[surface] if isinstance(expect, dict) else expect)
            check(rows[surface] == wanted, f"{label}: {surface} 감사 기록 불일치 {sorted(rows[surface].elements())}")
        return results

    def operations(self, actor):
        return self.fixture.ask("operations").get(actor, 0)

    # 초기 승인·로그인·시드

    def bootstrap(self, chaos=0):
        password = secrets.token_urlsafe(24)
        self.scanner.add(password)
        setup, socket_path = self.ready["setupToken"], self.ready["socket"]
        local = lambda method, path, body=None, token="": self.rest.call(method, path, token, body, socket_path=socket_path)
        self.expect(local("GET", "/api/v1/bootstrap/status"), 200, "초기 상태")
        challenge = self.expect(local("POST", "/api/v1/bootstrap/begin", {"account": ACCOUNT, "password": password}, setup),
                                200, "초기 승인 시작").body
        secret = parse_qs(urlparse(challenge["totpURI"]).query)["secret"][0]
        self.scanner.add(secret)
        self.totp = Authenticator(secret)
        result = self.expect(local("POST", "/api/v1/bootstrap/complete",
                                   {"challengeId": challenge["challengeId"], "totp": self.totp.code()}, setup),
                             200, "초기 승인 완료").body
        check(len(result["recoveryCodes"]) == 10 and result["subjectRef"], "초기 관리자·복구 코드 10개 누락")
        self.subject = result["subjectRef"]
        self.scanner.add(*result["recoveryCodes"])
        status = self.expect(local("GET", "/api/v1/bootstrap/status"), 200, "초기 승인 뒤 상태").body
        check(status["phase"] == "Ready" and status["access"]["adminMfaConfigured"], "초기 승인 상태가 Ready가 아님")
        login = self.expect(self.rest.call("POST", "/api/v1/auth/login", "", {"account": ACCOUNT, "password": password}),
                            200, "로그인").body
        self.scanner.add(login["challengeToken"])
        session = self.expect(self.rest.call("POST", "/api/v1/auth/login/verify", "",
                                             {"challengeToken": login["challengeToken"], "totp": self.totp.code()}),
                              200, "로그인 MFA").body
        self.human = session["sessionToken"]
        self.scanner.add(self.human)
        seeded = self.fixture.ask("seed", subject=self.subject, chaos=chaos)
        self.ids, self.apps, self.org = seeded["ids"], seeded["apps"], seeded["ids"]["org"]
        self.cli_env["CODENAME_ORG"] = self.org

    def step_up(self, operation, digest, *, project=None, environment=None, target=None):
        totp = self.totp.code()
        intent = {"operation": operation, "orgRef": self.org, "requestDigest": digest}
        for name, value in (("projectRef", project), ("environmentRef", environment), ("targetRef", target)):
            if value:
                intent[name] = value
        challenge = self.human_call("POST", "/api/v1/auth/step-up/challenge", intent)
        proof = self.human_call("POST", "/api/v1/auth/step-up/verify", {"challengeId": challenge["challengeId"], "totp": totp})["proof"]
        self.scanner.add(proof)
        return proof

    def issue_ai_token(self):
        body = {"kind": "ai", "projectRef": self.ids["project"], "scopes": AI_SCOPES, "toolsets": ["deploy", "read"],
                "risk": "change", "ipAllowlist": ["127.0.0.0/8"], "ttlSeconds": 3600}
        digest = self.fixture.ask("tokenIntent", project=self.ids["project"], scopes=AI_SCOPES, toolsets=body["toolsets"],
                                  risk="change", ips=body["ipAllowlist"], ttlSeconds=3600)["digest"]
        proof = self.step_up("createToken", digest, project=self.ids["project"])
        issued = self.human_call("POST", f"/api/v1/organizations/{self.org}/tokens", body,
                                 {"Idempotency-Key": key(), "Codename-Step-Up": proof}, status=201)
        check(issued["token"].startswith("cdn_ai_"), "AI 토큰 형식 불일치")
        self.scanner.add(issued["token"])
        return issued["token"], issued["metadata"]["uid"]

    # 단계 A: 조회 패리티와 범위 밖 거부

    def reads(self, token, mcp):
        app, revision = "deploy-rest", self.apps["deploy-rest"]["revision"]
        for tool, path, args in (("revision_list", "/revisions", ["revision", "list"]),
                                 ("revision_show", "/revisions/" + revision, ["revision", "show", revision]),
                                 ("release_list", "/releases", ["release", "list"])):
            rest = self.expect(self.rest.call("GET", self.app_path(app) + path, token), 200, tool).body
            extra = {"revisionId": revision} if tool == "revision_show" else {}
            same(rest, self.cli.run(token, [*args, *self.cli_scope(app)]), mcp.tool(tool, self.mcp_scope(app, **extra)), tool)
            if tool == "revision_list":
                check([item["metadata"]["uid"] for item in rest["items"]] == [revision], "시드 리비전 목록 불일치")
        # Scope and credential refusals outside the plan service add no audit rows; they are kept as evidence only.
        denied = self.audited("scope-denied", {
            "rest": lambda: self.rest.call("GET", self.app_path("outside") + "/revisions", token),
            "cli": lambda: self.cli.run(token, ["revision", "list", *self.cli_scope("outside")], expected=4),
            "mcp": lambda: mcp.tool("revision_list", self.mcp_scope("outside"), error=True),
        })
        return problem("E-RES-001", 404, denied["rest"], denied["cli"], denied["mcp"])

    # 단계 B: 보호 환경 배포 계획과 멱등 재생

    def deploy_plans(self, token, mcp):
        body = lambda name: {"baseGeneration": 1, "revisionRef": self.apps[name]["revision"]}
        keys = {surface: key() for surface in ("rest", "cli", "mcp")}
        create = {
            "rest": lambda: self.expect(self.rest.call("POST", self.app_path("deploy-rest") + "/releases/plan", token,
                                                       body("deploy-rest"), {"Idempotency-Key": keys["rest"]}), 201, "REST 배포 계획").body,
            "cli": lambda: self.cli.run(token, ["app", "deploy", *self.cli_scope("deploy-cli"), "--from-stdin",
                                                "--idempotency-key", keys["cli"]], stdin=json.dumps(body("deploy-cli"))),
            "mcp": lambda: mcp.tool("app_deploy", self.mcp_scope("deploy-mcp", **{"Idempotency-Key": keys["mcp"],
                                                                                  "body": body("deploy-mcp")})),
        }
        plans = self.audited("deploy-plan", create, [allowed("planAppDeploy")])
        replays = self.audited("deploy-plan-replay", create, [allowed("planAppDeploy")])
        for surface, plan in plans.items():
            check(replays[surface]["metadata"]["uid"] == plan["metadata"]["uid"], f"{surface} 계획 멱등 재생이 다른 계획을 반환")
            check(plan["status"]["phase"] == "AwaitingApproval" and plan["status"]["risk"] == "change"
                  and plan["status"]["requiredApprovals"] == [{"count": 1, "kind": "person"}],
                  f"{surface} 보호 환경 change 계획이 사람 승인을 요구하지 않음")
        check(plan_shape(plans["rest"]) == plan_shape(plans["cli"]) == plan_shape(plans["mcp"]), "세 표면의 배포 계획 구조 불일치")
        # Only held-resolution plans carry untrusted review text; any block present must keep the surface label.
        check(sources(plans["rest"]) | sources(plans["cli"]) <= {REVIEW_SOURCE} and sources(plans["mcp"]) <= {"app_deploy"},
              f"계획 비신뢰 블록 출처 레이블 불일치: {[sorted(sources(plans[name])) for name in SURFACES]}")
        plan_id = plans["rest"]["metadata"]["uid"]
        same(self.expect(self.rest.call("GET", "/api/v1/change-plans/" + plan_id, token), 200, "계획 조회").body,
             self.cli.run(token, ["plan", "show", plan_id]), mcp.tool("plan_show", {"planId": plan_id}), "plan_show")
        return plans

    def refuse_all(self, label, token, mcp, plan, code, status, *, cli_exit, match=None, local_cli=False):
        """Review and apply one plan through every surface with identical inputs and require the same refusal."""
        plan_id = plan["metadata"]["uid"]
        match = match or '"' + plan["status"]["digest"] + '"'

        def rest():
            self.expect(self.rest.call("GET", "/api/v1/change-plans/" + plan_id, token), 200, "적용 전 검토")
            return self.rest.call("POST", f"/api/v1/change-plans/{plan_id}/apply", token, {},
                                  {"If-Match": match, "Idempotency-Key": key()})

        def mcp_apply():
            mcp.tool("plan_show", {"planId": plan_id})
            return mcp.tool("plan_apply", {"planId": plan_id, "If-Match": match, "Idempotency-Key": key()}, error=True)

        server = [REVIEWED, refused("applyChangePlan", code)]
        # A CLI that rejects the reviewed digest locally never reaches the apply endpoint.
        result = self.audited(label, {
            "rest": rest,
            "cli": lambda: self.cli.run(token, ["plan", "apply", plan_id, "--if-match", match, "--yes", "--no-wait"],
                                        expected=cli_exit),
            "mcp": mcp_apply,
        }, {"rest": server, "cli": [REVIEWED] if local_cli else server, "mcp": server})
        return problem(code, status, result["rest"], result["cli"], result["mcp"], local_cli=local_cli)

    # 단계 C: 승인 없는 적용과 오래된 If-Match

    def refused_applies(self, token, actor, mcp, plan):
        before = self.operations(actor)
        report = {"withoutApproval": self.refuse_all("apply-without-approval", token, mcp, plan, "E-APPROVAL-001", 403, cli_exit=7),
                  "staleIfMatch": self.refuse_all("apply-stale-if-match", token, mcp, plan, "E-PLAN-001", 412, cli_exit=5,
                                                  match=STALE_MATCH, local_cli=True)}
        check(self.operations(actor) == before, "거부된 적용이 작업을 만듦")
        return report

    # 단계 D: 사람 승인·거부와 사람 전용 경계

    def approvals(self, plans, token, mcp):
        page = self.human_call("GET", f"/api/v1/organizations/{self.org}/approvals")
        by_plan = {item["spec"]["planRef"]: item["metadata"]["uid"] for item in page["items"]}
        approvals = {surface: by_plan[plan["metadata"]["uid"]] for surface, plan in plans.items()}
        refused = self.rest.call("POST", f"/api/v1/organizations/{self.org}/approvals/{approvals['rest']}/approve", token, {},
                                 {"If-Match": '"' + plans["rest"]["status"]["digest"] + '"', "Idempotency-Key": key(),
                                  "Codename-Step-Up": "A" * 43})
        check(refused.status == 401 and refused.body.get("code") == "E-AUTH-001",
              f"AI 자격의 사람 승인이 사람 세션 요구로 거부되지 않음 (HTTP {refused.status})")
        names = mcp.tools()
        check({"app_deploy", "plan_apply", "plan_show", "release_rollback"} <= set(names)
              and not [name for name in names if "approval" in name or "token" in name], "MCP 사람 전용 도구 노출")
        for surface, deny in (("rest", False), ("cli", False), ("mcp", True)):
            self.decide(plans[surface], approvals[surface], deny)
        return approvals, {"aiApproveStatus": refused.status, "aiApproveCode": refused.body.get("code"), "mcpTools": len(names)}

    def decide(self, plan, approval, deny):
        digest = plan["status"]["digest"]
        meta = plan["metadata"]
        intent = self.fixture.ask("approvalIntent", project=meta["project"], environment=meta["environment"], approval=approval,
                                  plan=meta["uid"], digest=digest, deny=deny)["digest"]
        operation = "denyApproval" if deny else "approveApproval"
        proof = self.step_up(operation, intent, project=meta["project"], environment=meta["environment"], target=approval)
        decided = self.human_call("POST", f"/api/v1/organizations/{self.org}/approvals/{approval}/{'deny' if deny else 'approve'}",
                                  {}, {"If-Match": '"' + digest + '"', "Idempotency-Key": key(), "Codename-Step-Up": proof})
        check(decided["status"]["phase"] == ("Denied" if deny else "Approved"), f"{operation} 결과 단계 불일치")

    # 단계 E: 승인된 적용, 재생, 거부된 계획과 작업·릴리스 조회

    def approved_applies(self, token, actor, mcp, plans, approvals):
        before = self.operations(actor)
        rest_key, cli_key = key(), key()
        rest_apply = lambda: self.rest.call("POST", f"/api/v1/change-plans/{plans['rest']['metadata']['uid']}/apply", token,
                                            {"approvalRef": approvals["rest"]},
                                            {"If-Match": '"' + plans["rest"]["status"]["digest"] + '"', "Idempotency-Key": rest_key})
        cli_apply = lambda: self.cli.run(token, ["plan", "apply", plans["cli"]["metadata"]["uid"], "--if-match",
                                                 '"' + plans["cli"]["status"]["digest"] + '"', "--approval-ref", approvals["cli"],
                                                 "--yes", "--no-wait", "--idempotency-key", cli_key])
        expect = {"rest": [allowed("applyChangePlan")], "cli": [REVIEWED, allowed("applyChangePlan")]}
        first = self.audited("approved-apply", {"rest": rest_apply, "cli": cli_apply}, expect)
        replay = self.audited("approved-apply-replay", {"rest": rest_apply, "cli": cli_apply}, expect)
        operation = self.expect(first["rest"], 202, "REST 승인 적용").body
        check(self.expect(replay["rest"], 202, "REST 적용 재생").body["metadata"]["uid"] == operation["metadata"]["uid"]
              and replay["cli"]["metadata"]["uid"] == first["cli"]["metadata"]["uid"], "적용 재생이 다른 작업을 반환")
        check(self.operations(actor) == before + 2, "승인된 두 적용의 작업 수 불일치")
        denied = self.refuse_all("apply-denied-plan", token, mcp, plans["mcp"], "E-PLAN-007", 403, cli_exit=3)
        check(self.operations(actor) == before + 2, "거부된 계획 적용이 작업을 만듦")
        op = operation["metadata"]["uid"]
        same(self.expect(self.rest.call("GET", "/api/v1/operations/" + op, token), 200, "작업 조회").body,
             self.cli.run(token, ["operation", "show", op]), mcp.tool("operation_show", {"operationId": op}), "operation_show")
        release = self.expect(self.rest.call("GET", self.app_path("deploy-rest") + "/releases/" + op, token), 200, "릴리스 조회").body
        same(release, self.cli.run(token, ["release", "show", op, *self.cli_scope("deploy-rest")]),
             mcp.tool("release_show", self.mcp_scope("deploy-rest", releaseId=op)), "release_show")
        check(release["spec"]["revisionRef"] == self.apps["deploy-rest"]["revision"], "릴리스 리비전 불일치")
        return {"operations": [op, first["cli"]["metadata"]["uid"]], "deniedPlan": denied}

    # 단계 F: 비보호 환경 되돌리기와 AI 동시 작업 상한

    def rollbacks(self, token, actor, mcp):
        body = lambda name: {"baseGeneration": 1, "placementRef": self.apps[name]["placement"]}
        keys = {surface: key() for surface in SURFACES}
        plans = self.audited("rollback-plan", {
            "rest": lambda: self.expect(self.rest.call("POST", self.app_path("rollback-rest") + "/releases/rollback/plan", token,
                                                       body("rollback-rest"), {"Idempotency-Key": keys["rest"]}),
                                        201, "REST 되돌리기 계획").body,
            "cli": lambda: self.cli.run(token, ["release", "rollback", *self.cli_scope("rollback-cli"), "--from-stdin",
                                                "--idempotency-key", keys["cli"]], stdin=json.dumps(body("rollback-cli"))),
            "mcp": lambda: mcp.tool("release_rollback", self.mcp_scope("rollback-mcp", **{"Idempotency-Key": keys["mcp"],
                                                                                          "body": body("rollback-mcp")})),
        }, [allowed("planReleaseRollback")])
        for surface, plan in plans.items():
            check(plan["status"]["phase"] == "Ready" and plan["status"]["requiredApprovals"] == [],
                  f"{surface} 비보호 환경 되돌리기가 승인 대기로 남음")
        check(plan_shape(plans["rest"]) == plan_shape(plans["cli"]) == plan_shape(plans["mcp"]), "되돌리기 계획 구조 불일치")
        before = self.operations(actor)
        match = lambda surface: '"' + plans[surface]["status"]["digest"] + '"'
        uid = lambda surface: plans[surface]["metadata"]["uid"]
        applied = self.audited("rollback-apply", {
            "rest": lambda: self.rest.call("POST", f"/api/v1/change-plans/{uid('rest')}/apply", token, {},
                                           {"If-Match": match("rest"), "Idempotency-Key": key()}),
            "cli": lambda: self.cli.run(token, ["plan", "apply", uid("cli"), "--if-match", match("cli"), "--yes", "--no-wait"]),
            "mcp": lambda: mcp.tool("plan_apply", {"planId": uid("mcp"), "If-Match": match("mcp"), "Idempotency-Key": key()}),
        }, {"rest": [allowed("applyChangePlan")], "cli": [REVIEWED, allowed("applyChangePlan")], "mcp": [allowed("applyChangePlan")]})
        operations = [self.expect(applied["rest"], 202, "REST 되돌리기 적용").body, applied["cli"], applied["mcp"]]
        check(self.operations(actor) == before + 3, "되돌리기 적용 작업 수 불일치")
        for name, operation in zip(("rollback-rest", "rollback-cli", "rollback-mcp"), operations):
            release = self.expect(self.rest.call("GET", self.app_path(name) + "/releases/" + operation["metadata"]["uid"], token),
                                  200, "되돌리기 릴리스").body
            check(release["spec"]["revisionRef"] == self.apps[name]["revision"]
                  and release["spec"]["placementRefs"] == [self.apps[name]["placement"]], f"{name} 되돌리기 대상 불일치")
        op = operations[2]["metadata"]["uid"]
        same(self.expect(self.rest.call("GET", self.app_path("rollback-mcp") + "/releases/" + op, token), 200, "릴리스").body,
             self.cli.run(token, ["release", "show", op, *self.cli_scope("rollback-mcp")]),
             mcp.tool("release_show", self.mcp_scope("rollback-mcp", releaseId=op)), "release_show")
        spare = self.expect(self.rest.call("POST", self.app_path("rollback-spare") + "/releases/rollback/plan", token,
                                           body("rollback-spare"), {"Idempotency-Key": key()}), 201, "여분 계획").body
        limited = self.refuse_all("apply-active-limit", token, mcp, spare, "E-AI-003", 429, cli_exit=1)
        check(self.operations(actor) == before + 3, "상한 초과 적용이 작업을 만듦")
        return spare, {"operations": [item["metadata"]["uid"] for item in operations], "activeLimit": limited}

    # 단계 G: 조직 AI 쓰기 중지(킬 스위치)의 REST 경계

    def organization_generation(self):
        """disableAI and enableAI compare against the organization policy generation getOrg exposes as rv-N."""
        version = self.human_call("GET", f"/api/v1/organizations/{self.org}")["metadata"]["resourceVersion"]
        check(version.startswith("rv-"), f"조직 resourceVersion 형식 불일치 {version}")
        return int(version.removeprefix("rv-"))

    def switch_ai(self, action, base, idempotency, token=None, proof=None):
        headers = {"Idempotency-Key": idempotency}
        if proof:
            headers["Codename-Step-Up"] = proof
        return self.rest.call("POST", f"/api/v1/organizations/{self.org}/ai/{action}", token or self.human,
                              {"baseGeneration": base}, headers)

    def operation_list(self, token, mcp):
        """The AI token lists the operations of its own organization and project on all three surfaces."""
        rest = self.expect(self.rest.call("GET", "/api/v1/operations", token), 200, "작업 목록").body
        same(rest, self.cli.run(token, ["operation", "list"]), mcp.tool("operation_list", {}), "operation_list")
        return {item["metadata"]["uid"]: (item["status"]["phase"], item["status"].get("reason")) for item in rest["items"]}

    def kill_switch(self, deploy_token, deploy_mcp, rollback_token, rollback_actor, rollback_mcp, spare, ai_operations):
        """Disable and re-enable organization AI writes through REST and observe every surface in between."""
        plan_id, match = spare["metadata"]["uid"], '"' + spare["status"]["digest"] + '"'
        before = self.operations(rollback_actor)
        queued = self.operation_list(deploy_token, deploy_mcp)
        check(all(queued.get(uid) == ("Queued", None) for uid in ai_operations), f"중지 전 AI 작업 상태 불일치 {queued}")
        base = self.organization_generation()
        # The switch is a human-session action: AI tokens get the hidden-resource answer before any side effect.
        ai_attempts = self.audited("kill-switch-ai-caller", {
            "disable": lambda: self.switch_ai("disable", base, key(), deploy_token),
            "enable": lambda: self.switch_ai("enable", base, key(), deploy_token, "A" * 43),
        }, [])
        for action, reply in ai_attempts.items():
            check(reply.status == 404 and reply.body.get("code") == "E-RES-001", f"AI 토큰 {action}AI 응답 {reply.status}")
        disable_key = key()
        disabled = self.audited("kill-switch-disable", {"rest": lambda: self.switch_ai("disable", base, disable_key)},
                                [allowed("disableAI")])["rest"]
        check(self.expect(disabled, 200, "AI 쓰기 중지").body == {"disabled": True, "policyGeneration": base + 1},
              f"AI 쓰기 중지 응답 불일치 {disabled.body}")
        replayed = self.audited("kill-switch-disable-replay", {"rest": lambda: self.switch_ai("disable", base, disable_key)},
                                [])["rest"]
        check(self.expect(replayed, 200, "AI 쓰기 중지 재생").body == disabled.body, "중지 재생이 다른 세대를 반환")
        stale = self.audited("kill-switch-stale-base", {"rest": lambda: self.switch_ai("disable", base, key())}, [])["rest"]
        check(stale.status == 409 and stale.body.get("code") == "E-PLAN-003", f"낡은 세대 중지 응답 {stale.status}")
        cancelled = self.operation_list(deploy_token, deploy_mcp)
        check(all(cancelled.get(uid) == ("Cancelled", "ai-disabled") for uid in ai_operations),
              f"중지가 대기 중 AI 작업을 취소하지 않음 {cancelled}")
        body = {"baseGeneration": 1, "revisionRef": self.apps["deploy-mcp"]["revision"]}
        planned = self.audited("kill-switch-plan", {
            "rest": lambda: self.rest.call("POST", self.app_path("deploy-mcp") + "/releases/plan", deploy_token, body,
                                           {"Idempotency-Key": key()}),
            "cli": lambda: self.cli.run(deploy_token, ["app", "deploy", *self.cli_scope("deploy-mcp"), "--from-stdin"],
                                        stdin=json.dumps(body), expected=3),
            "mcp": lambda: deploy_mcp.tool("app_deploy", self.mcp_scope("deploy-mcp", **{"Idempotency-Key": key(), "body": body}),
                                           error=True),
        }, [refused("planAppDeploy", "E-AI-001")])
        reviewed = self.audited("kill-switch-review", {
            "rest": lambda: self.rest.call("GET", "/api/v1/change-plans/" + plan_id, rollback_token),
            "cli": lambda: self.cli.run(rollback_token, ["plan", "show", plan_id], expected=3),
            "mcp": lambda: rollback_mcp.tool("plan_show", {"planId": plan_id}, error=True),
        }, [refused("getChangePlan", "E-AI-001")])
        # Change plans re-authorize their original write action, so the CLI's own review read is what the switch refuses.
        applied = self.audited("kill-switch-apply", {
            "rest": lambda: self.rest.call("POST", f"/api/v1/change-plans/{plan_id}/apply", rollback_token, {},
                                           {"If-Match": match, "Idempotency-Key": key()}),
            "cli": lambda: self.cli.run(rollback_token, ["plan", "apply", plan_id, "--if-match", match, "--yes", "--no-wait"],
                                        expected=3),
            "mcp": lambda: rollback_mcp.tool("plan_apply", {"planId": plan_id, "If-Match": match, "Idempotency-Key": key()},
                                             error=True),
        }, {"rest": [refused("applyChangePlan", "E-AI-001")], "cli": [refused("getChangePlan", "E-AI-001")],
            "mcp": [refused("applyChangePlan", "E-AI-001")]})
        read = self.expect(self.rest.call("GET", self.app_path("deploy-mcp") + "/revisions", deploy_token), 200, "중지 중 조회")
        same(read.body, self.cli.run(deploy_token, ["revision", "list", *self.cli_scope("deploy-mcp")]),
             deploy_mcp.tool("revision_list", self.mcp_scope("deploy-mcp")), "revision_list")
        check(self.operations(rollback_actor) == before, "AI 쓰기 중지 중 작업이 생김")
        # Re-enabling needs a step-up proof bound to the organization and the exact request body.
        unproven = self.audited("kill-switch-enable-unproven", {
            "rest": lambda: self.switch_ai("enable", base + 1, key(), proof="A" * 43)})["rest"]
        check(unproven.status == 403 and unproven.body.get("code") == "E-AUTH-003", f"증거 없는 재개 응답 {unproven.status}")
        body_digest = "sha256:" + hashlib.sha256(json.dumps({"baseGeneration": base + 1}, separators=(",", ":")).encode()).hexdigest()
        proof = self.step_up("enableAI", body_digest, target=self.org)
        enabled = self.audited("kill-switch-enable", {"rest": lambda: self.switch_ai("enable", base + 1, key(), proof=proof)},
                               [allowed("enableAI")])["rest"]
        check(self.expect(enabled, 200, "AI 쓰기 재개").body == {"disabled": False, "policyGeneration": base + 2},
              f"AI 쓰기 재개 응답 불일치 {enabled.body}")
        self.expect(self.rest.call("GET", "/api/v1/change-plans/" + plan_id, rollback_token), 200, "재개 뒤 계획 조회")
        check(self.operation_list(deploy_token, deploy_mcp) == cancelled, "재개가 취소된 작업을 되살림")
        return {"aiCaller": {action: reply.status for action, reply in ai_attempts.items()},
                "switch": {"disable": disabled.request_id, "enable": enabled.request_id, "stale": stale.body["code"],
                           "unproven": unproven.body["code"]},
                "cancelled": sorted(ai_operations),
                "audit": self.audit_parity(deploy_token, deploy_mcp, {"disableAI": disabled, "enableAI": enabled}),
                "plan": problem("E-AI-001", 403, planned["rest"], planned["cli"], planned["mcp"]),
                "review": problem("E-AI-001", 403, reviewed["rest"], reviewed["cli"], reviewed["mcp"]),
                "apply": problem("E-AI-001", 403, applied["rest"], applied["cli"], applied["mcp"])}

    def audit_parity(self, ai_token, ai_mcp, switched):
        """The human audit view lists each switch once on REST and CLI; AI callers get the hidden-resource answer."""
        path = f"/api/v1/organizations/{self.org}/audit?action="
        for action, reply in switched.items():
            rest = self.human_call("GET", path + action)
            equivalent(rest, self.cli.run(self.human, ["audit", "list", "--org-id", self.org, "--action", action]), None, "cli")
            check([(item["action"], item["result"], item["requestId"], item.get("actorRef")) for item in rest["items"]]
                  == [(action, "allowed", reply.request_id, self.subject)], f"{action} 감사 목록 불일치 {rest['items']}")
        hidden = self.rest.call("GET", path + "disableAI", ai_token)
        listed = ai_mcp.tool("audit_list", {"orgId": self.org, "action": "disableAI"}, error=True)
        check(hidden.status == 404 and hidden.body.get("code") == "E-RES-001" and listed["code"] == "E-RES-001",
              f"AI 토큰의 감사 목록 응답 {hidden.status}/{listed.get('code')}")
        return {"actions": sorted(switched), "aiStatus": hidden.status}

    # 단계 H: 토큰 폐기의 세 표면 동시 반영

    def revocation(self, token, token_id, mcp, survivor, survivor_id):
        digest = self.fixture.ask("revokeIntent", token=token_id)["digest"]
        proof = self.step_up("revokeToken", digest, target=token_id)
        revoked = self.human_call("POST", f"/api/v1/organizations/{self.org}/tokens/{token_id}/revoke", {},
                                  {"Idempotency-Key": key(), "Codename-Step-Up": proof})
        check(revoked["uid"] == token_id and revoked.get("revokedAt"), "토큰 폐기 응답 불일치")
        denied = self.audited("revoked-token", {
            "rest": lambda: self.rest.call("GET", self.app_path("rollback-mcp") + "/revisions", token),
            "cli": lambda: self.cli.run(token, ["revision", "list", *self.cli_scope("rollback-mcp")], expected=3),
            "mcp": lambda: mcp.tool("revision_list", self.mcp_scope("rollback-mcp"), error=True),
        })
        self.expect(self.rest.call("GET", self.app_path("rollback-mcp") + "/revisions", survivor), 200, "남은 토큰 조회")
        path = f"/api/v1/organizations/{self.org}/tokens?kind=ai"
        tokens = self.human_call("GET", path)
        equivalent(tokens, self.cli.run(self.human, ["token", "list", "--org-id", self.org, "--kind", "ai"]), None, "cli")
        state = {item["uid"]: bool(item.get("revokedAt")) for item in tokens["items"]}
        check(state == {token_id: True, survivor_id: False}, f"토큰 목록의 폐기 상태 불일치 {state}")
        hidden = self.rest.call("GET", path, survivor)
        check(hidden.status == 404 and hidden.body.get("code") == "E-RES-001", f"AI 토큰의 토큰 목록 응답 {hidden.status}")
        return dict(problem("E-AUTH-001", 401, denied["rest"], denied["cli"], denied["mcp"]),
                    listed={"revoked": token_id, "active": survivor_id, "aiStatus": hidden.status})

    def run(self):
        started = time.monotonic()
        self.bootstrap()
        deploy_token, deploy_id = self.issue_ai_token()
        deploy_mcp = self.mcp(deploy_token)
        report = self.report
        report["scopeDenied"] = self.reads(deploy_token, deploy_mcp)
        plans = self.deploy_plans(deploy_token, deploy_mcp)
        report["refused"] = self.refused_applies(deploy_token, deploy_id, deploy_mcp, plans["rest"])
        approvals, report["humanOnly"] = self.approvals(plans, deploy_token, deploy_mcp)
        report["approved"] = self.approved_applies(deploy_token, deploy_id, deploy_mcp, plans, approvals)
        rollback_token, rollback_id = self.issue_ai_token()
        rollback_mcp = self.mcp(rollback_token)
        spare, report["rollback"] = self.rollbacks(rollback_token, rollback_id, rollback_mcp)
        report["killSwitch"] = self.kill_switch(deploy_token, deploy_mcp, rollback_token, rollback_id, rollback_mcp, spare,
                                                report["approved"]["operations"] + report["rollback"]["operations"])
        report["revoked"] = self.revocation(rollback_token, rollback_id, rollback_mcp, deploy_token, deploy_id)
        rollback_mcp.close()
        deploy_mcp.close()
        audit = self.fixture.ask("audit", after=0)
        self.scanner.clean(json.dumps(audit), "감사 기록")
        report["auditEvents"] = {"tenant": len(audit["events"]), "installation": len(audit["installation"])}
        report["totpSteps"] = len(self.totp.steps)
        report["cliRuns"] = self.cli.runs
        report["elapsed_s"] = round(time.monotonic() - started, 1)
        return report


class Fixture:
    def __init__(self, child):
        self.child = child
        self.wire = Wire(child.stdout)

    def ready(self):
        return json.loads(self.wire.line(timeout=240))

    def ask(self, op, **fields):
        self.child.stdin.write(json.dumps(dict(fields, op=op)).encode() + b"\n")
        self.child.stdin.flush()
        reply = json.loads(self.wire.line(timeout=60))
        check(not (isinstance(reply, dict) and "error" in reply), f"제어면 픽스처 실패: {reply.get('error', '')}")
        return reply


def stop(child, timeout):
    if child.poll() is None:
        child.send_signal(signal.SIGTERM)
    try:
        return child.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        child.kill()
        child.wait(timeout=5)
        raise


def journey(bin_dir, scratch, env, evidence):
    """Run E2E-25 and return sanitized observations; raises RuntimeError on any parity failure."""
    plane, home = scratch / "control-plane", scratch / "home"
    plane.mkdir(mode=0o700)
    home.mkdir(mode=0o700)
    fixture_env = dict(env, CN_E2E_FIXTURE=str(plane))
    api_env = {name: value for name, value in env.items() if not name.startswith("CODENAME_")}
    with (evidence / "e2e-25-fixture.log").open("wb") as log, subprocess.Popen(
            [bin_dir / "e2e.test", "-test.run=^TestServeControlPlane$"], env=fixture_env,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log) as child:
        api = None
        try:
            fixture = Fixture(child)
            ready = fixture.ready()
            api = subprocess.Popen([bin_dir / "codename-server", "--role", "api"], env=dict(api_env, **ready["env"]),
                                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            logs = Drain(api.stderr, api_started)
            check(logs.event.wait(60) and api.poll() is None, "API 프로세스가 시작 단계에 도달하지 못함")
            run = Journey(bin_dir, home, ready, fixture)
            report = run.run()
            code = stop(api, 95)
            text = logs.text()
            (evidence / "e2e-25-api.log").write_bytes(text)
            check(code == 0 and b'"phase":"stopped"' in text, f"API 정상 종료 실패 (종료 코드 {code})")
            run.scanner.clean(text, "API 로그")
            api = None
        finally:
            if api is not None:
                stop(api, 95)
            child.stdin.close()
            child.stdin = None
            try:
                fixture_code = child.wait(timeout=120)
            except subprocess.TimeoutExpired:
                # SIGTERM still runs the testkit cleanup that removes the PostgreSQL container.
                fixture_code = stop(child, 95)
        check(fixture_code == 0, f"제어면 픽스처 종료 코드 {fixture_code}")
    return report
