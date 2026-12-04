"""E2E-25: the shipped API, CLI and MCP processes against one PostgreSQL-backed control plane.

The Go fixture TestServeControlPlane owns PostgreSQL, the schema and every digest that must match the
server's canonical encoding. This module starts the real processes and compares the three surfaces.
"""

import base64
from collections import Counter, namedtuple
from datetime import datetime, timezone
import hashlib
import hmac
import http.client
import json
from pathlib import Path
import re
import secrets
import signal
import socket
import ssl
import subprocess
from tempfile import TemporaryDirectory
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


def key():
    return secrets.token_hex(16)


def allowed(action):
    """Accepted tenant actions are written to audit_events."""
    return ("events", action, "allowed", None)


def refused(action, code):
    """A refusal decided inside the caller's organization, plan-service denials included, is written to that
    organization's audit_events with the problem code (D-061)."""
    return ("events", action, "denied", code)


def outside(action, code):
    """A request about another organization is audited in installation_audit only (D-061)."""
    return ("installation", action, "denied", code)


# Fields a denied organization audit row may hold (B.13.3): the problem code, the operationId and the received path IDs
# describe the request; subjectRef, the revoked credential and the summary count describe the requester.
REQUEST_FIELDS = {"code", "operationId", "pathIds", "subjectRef", "credentialRef", "count"}

# The rows the API writes about its own 401 summary run in installation_audit (D-061 정정, AUDR-003; 12 §5.1): one when a
# process starts, one when a clean stop has written every open window, and, at a start after a run that never stopped
# cleanly, a loss marker holding that run's start time and the new one.
RUN_STARTED, RUN_STOPPED, RUN_LOST = "authenticationSummaryStarted", "authenticationSummaryStopped", "authenticationSummaryLossPossible"
RUN_ACTIONS = (RUN_STARTED, RUN_STOPPED, RUN_LOST)


def ordered(rows):
    """Audit row tuples in a stable order; the code is None on allowed rows."""
    return sorted(map(list, rows), key=lambda row: [value or "" for value in row])


def request_digest(body):
    """The step-up digest of a JSON request body: SHA-256 over its RFC 8785 form, which for the ASCII keys, strings and
    integers sent here is the sorted compact encoding."""
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return "sha256:" + hashlib.sha256(canonical.encode()).hexdigest()


REVIEWED = allowed("getChangePlan")
STEP_UP_AUDIT = [("installation", action, "allowed", None) for action in ("startStepUp", "finishStepUp")]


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

    def run(self, token, args, *, stdin=None, expected=0, credential_file=None):
        self.runs += 1
        result = subprocess.run([self.binary, *args, "-o", "json"], env=dict(self.env, CODENAME_TOKEN=token),
                                input=stdin.encode() if stdin else None, capture_output=True, timeout=30, check=False)
        if credential_file is not None and credential_file.is_file():
            self.scanner.add(credential_file.read_text().strip())
        self.scanner.clean(result.stdout + result.stderr, "CLI " + " ".join(args[:2]))
        check(result.returncode == expected,
              f"CLI {' '.join(args[:2])}: 종료 {result.returncode}, 예상 {expected} ({result.stdout[:200]!r})")
        return json.loads(result.stdout)


class MCPSession:
    def __init__(self, binary, env, scanner, toolsets):
        self.child = subprocess.Popen([binary, "mcp", "serve", f"--toolsets={toolsets}"], env=env, stdin=subprocess.PIPE,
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

    def disabled(self, name, arguments):
        """An unregistered tool is refused as invalid input before any REST request."""
        reply = self.rpc("tools/call", name=name, arguments=arguments)
        error = reply.get("error") or {}
        check("result" not in reply and error.get("code") == -32602 and error.get("message") == "E-MCP-001",
              f"MCP {name}: 비활성 도구의 거부(-32602 E-MCP-001) 응답 불일치 {reply}")
        return {"rpcCode": error["code"], "code": error["message"]}

    def tools(self):
        listed, cursor = [], ""
        while True:
            page = self.rpc("tools/list", cursor=cursor)["result"]
            listed.extend(page["tools"])
            if not page.get("nextCursor"):
                return listed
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
    """The same problem on every surface. mcp is the MCPSession.disabled result where the alpha's MCP has no such write
    tool (D-063 4): that refusal never reaches the server, so it carries no request ID."""
    check(rest.status == status and rest.body["code"] == code and rest.body.get("requestId") == rest.request_id,
          f"REST 문제 {rest.status}/{rest.body.get('code')}, 예상 {status}/{code}")
    check(cli["code"] == code and cli["status"] == status, f"CLI 문제 {cli.get('status')}/{cli.get('code')}")
    ids = [rest.request_id] + ([] if local_cli else [cli["requestId"]])
    if "rpcCode" in mcp:
        reported = {"code": code, "status": status, "mcp": mcp["code"]}
    else:
        check(mcp["code"] == code and mcp["status"] == status, f"MCP 문제 {mcp.get('status')}/{mcp.get('code')}")
        ids.append(mcp["requestId"])
        reported = {"code": code, "status": status}
    check(local_cli == ("requestId" not in cli), "CLI 로컬 선거부와 서버 요청 ID 구분 실패")
    check(len({str(uuid.UUID(value)) for value in ids}) == len(ids), "요청 추적 ID 재사용")
    return dict(reported, requestIds=ids)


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
        self.bin_dir, self.home, self.ready, self.fixture = bin_dir, home, ready, fixture
        self.scanner = Scanner()
        self.scanner.add(ready["setupToken"])
        self.rest = Rest(ready["origin"], ready["ca"], self.scanner)
        self.cli_env = {"LANG": "C.UTF-8", "HOME": str(home), "XDG_CONFIG_HOME": str(home), "CODENAME_SERVER": ready["origin"],
                        "CODENAME_CA_FILE": ready["ca"], "CODENAME_NONINTERACTIVE": "1"}
        self.cli = CLI(bin_dir / "codename", self.cli_env, self.scanner)
        self.audit_mark = self.setup_mark = self.elsewhere_mark = 0
        # Audit expectations and B.13.3 attribution are checked after the last stage, so one run shows every surface.
        self.audit_mismatches, self.attribution = [], []
        self.report = {"audit": {}, "runs": {}, "mcpWriteRefused": Counter(), "humanCLI": {}}
        # 401 summaries and run rows set aside by audit_rows for drained() and restarted(); first_events keeps a revoked
        # credential's first-event rows with the revoked-token stage.
        self.windowed, self.runs, self.first_events, self.flood = [], [], False, ()
        self.revoked_token = self.revoked_secret = self.started = None

    # 공통 표면 호출

    def expect(self, reply, status, what):
        code = reply.body.get("code") if isinstance(reply.body, dict) else None
        check(reply.status == status, f"{what}: HTTP {reply.status} ({code}), 예상 {status}")
        return reply

    def human_call(self, method, path, body=None, headers=None, status=200):
        return self.expect(self.rest.call(method, path, self.human, body, headers), status, f"{method} {path}").body

    def app_path(self, name):
        return self.app_route(self.apps[name])

    def app_route(self, app):
        return (f"/api/v1/organizations/{self.org}/projects/{app['project']}/environments/{app['environment']}"
                f"/applications/{app['id']}")

    def cli_scope(self, name):
        app = self.apps[name]
        return ["--org-id", self.org, "--project-id", app["project"], "--environment-id", app["environment"], "--app-id", app["id"]]

    def mcp_scope(self, name, **extra):
        app = self.apps[name]
        return {"orgId": self.org, "projectId": app["project"], "environmentId": app["environment"], "appId": app["id"], **extra}

    def mcp(self, token, toolsets="read"):
        return MCPSession(self.bin_dir / "codename", dict(self.cli_env, CODENAME_TOKEN=token), self.scanner, toolsets)

    def audit_rows(self):
        """Return the audit rows added since the previous call as (table, row).

        The tables are the seeded organization's audit_events ("events"), installation_audit ("installation") and the
        audit_events of every other organization ("elsewhere"), which no request of this journey may write.

        401 summary rows go to self.windowed instead. A summary window's row is written when the window closes or when
        the API writes its open windows at a clean stop (D-061 해석, AUDR-003 정정), so the stage it lands in depends
        on time; drained() judges these rows after the stop. A revoked credential's first 401 in a window is written
        before the answer, so while first_events is set its organization row stays with the stage. The API's run rows,
        which no request writes, go to self.runs for lifecycle().
        """
        reply = self.fixture.ask("audit", after=self.audit_mark, afterInstallation=self.setup_mark,
                                 afterElsewhere=self.elsewhere_mark)
        for table, mark in (("events", "audit_mark"), ("installation", "setup_mark"), ("elsewhere", "elsewhere_mark")):
            if reply[table]:
                setattr(self, mark, reply[table][-1]["id"])
        added = []
        for table in ("events", "installation", "elsewhere"):
            for row in reply[table]:
                if table == "installation" and row["action"] in RUN_ACTIONS:
                    self.runs.append(row)
                elif (table != "elsewhere" and row["action"] == "authenticationFailure"
                      and not (self.first_events and table == "events")):
                    self.windowed.append((table, row))
                else:
                    added.append((table, row))
        return added

    @staticmethod
    def shape(table, row):
        return table, row["action"], row["result"], json.loads(row["fields"]).get("code")

    def audited(self, label, surfaces, expect=None, actor=None):
        """Run one action per surface and require the exact audit rows each surface added.

        expect is one row list for every surface or a per-surface map; None records the rows as evidence only. actor is
        the subject every added row has to name (B.13.3: the user ID, or the token ID for a token request). The rows
        of the last call are kept in last_rows.
        """
        self.audit_rows()
        results, self.last_rows = {}, {}
        for surface, run in surfaces.items():
            results[surface] = run()
            self.last_rows[surface] = self.audit_rows()
        shapes = {surface: [self.shape(table, row) for table, row in added] for surface, added in self.last_rows.items()}
        self.report["audit"][label] = {surface: ordered(rows) for surface, rows in shapes.items()}
        for surface in surfaces if expect is not None else ():
            wanted = Counter(expect[surface] if isinstance(expect, dict) else expect)
            if Counter(shapes[surface]) != wanted:
                self.audit_mismatches.append(f"{label}/{surface} {ordered(shapes[surface])}, 예상 {ordered(wanted.elements())}")
        for surface, added in self.last_rows.items() if actor else ():
            for table, row in added:
                self.attribute(f"{label}/{surface}", table, row, actor)
        return results

    def attribute(self, where, table, row, actor):
        """B.13.3: every audit row names the request's subject, and a denied organization row carries nothing of the
        target beyond the problem code and the received path IDs."""
        fields = json.loads(row["fields"])
        if row["actor"] != actor:
            self.attribution.append(f"{where} {table} {row['action']}/{row['result']}: 주체 {row['actor'] or '없음'}, 예상 {actor}")
        extra = set(fields) - REQUEST_FIELDS
        if table == "events" and row["result"] == "denied" and extra:
            self.attribution.append(f"{where} {row['action']}: 거부 행의 대상 쪽 필드 {sorted(extra)}")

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
        # Rows from here on come from authenticated requests, so each has to name its requester (B.13.3).
        self.audit_rows()
        self.journey_start = {"events": self.audit_mark, "installation": self.setup_mark}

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

    def issue_ai_token(self, *, cli=False):
        body = {"kind": "ai", "projectRef": self.ids["project"], "scopes": AI_SCOPES, "toolsets": ["deploy", "read"],
                "risk": "change", "ipAllowlist": ["127.0.0.0/8"], "ttlSeconds": 3600}
        path = f"/api/v1/organizations/{self.org}/tokens"
        if not cli:
            proof = self.step_up("createToken", request_digest(body), project=self.ids["project"])
            issued = self.human_call("POST", path, body, {"Idempotency-Key": key(), "Codename-Step-Up": proof}, status=201)
            check(issued["token"].startswith("cdn_ai_"), "AI 토큰 형식 불일치")
            self.scanner.add(issued["token"])
            return issued["token"], issued["metadata"]["uid"]

        with TemporaryDirectory(dir=self.home) as directory:
            request = Path(directory) / "request.json"
            credential = request.with_name("credential")
            request.write_text(json.dumps(body))
            args = ["token", "create", "--org-id", self.org, "--request-file", request,
                    "--credential-file", credential, "--totp-stdin", "--idempotency-key", key()]
            totp = self.totp.code()
            issued = self.audited("cli-token-create", {
                "cli": lambda: self.cli.run(self.human, args, stdin=totp, credential_file=credential),
            }, STEP_UP_AUDIT + [allowed("createToken")], actor=self.subject)["cli"]
            check(credential.is_file() and credential.stat().st_mode & 0o777 == 0o600, "CLI 자격 파일 권한 불일치")
            token = credential.read_text().removesuffix("\n")
            check(re.fullmatch(r"cdn_ai_[A-Za-z0-9_-]{43}", token), "CLI AI 토큰 형식 불일치")
        check(set(issued) == {"metadata", "publicExposure"}, "CLI 토큰 발급 응답에 예상 외 필드")
        metadata = issued["metadata"]
        items = self.human_call("GET", path + "?kind=ai")["items"]
        listed = [item for item in items if item["uid"] == metadata["uid"]]
        check(len(listed) == 1 and metadata["kind"] == "ai" and metadata["projectRef"] == body["projectRef"]
              and sorted(metadata["scopes"]) == sorted(AI_SCOPES) and not metadata.get("revokedAt"),
              "CLI 발급 토큰의 범위나 REST 목록 일치 건수 불일치")
        # The issuance response uses Go's clock, and PostgreSQL stores timestamps to microsecond precision.
        listed, = listed
        expiry = datetime.fromisoformat(metadata["expiresAt"].replace("Z", "+00:00"))
        stored_expiry = datetime.fromisoformat(listed["expiresAt"].replace("Z", "+00:00"))
        check(expiry == stored_expiry, "CLI 발급 토큰의 REST 목록 만료 시각 불일치")
        equivalent({**metadata, "expiresAt": listed["expiresAt"]}, listed, path="cli")
        self.report["humanCLI"]["token create"] = {"tokenId": metadata["uid"], "kind": metadata["kind"],
                                                    "credentialFileMode": "0600"}
        return token, metadata["uid"]

    # 단계 A: 조회 패리티와 범위 밖 거부

    def reads(self, token, token_id, mcp):
        app, revision = "deploy-rest", self.apps["deploy-rest"]["revision"]
        for tool, path, args in (("revision_list", "/revisions", ["revision", "list"]),
                                 ("revision_show", "/revisions/" + revision, ["revision", "show", revision]),
                                 ("release_list", "/releases", ["release", "list"])):
            rest = self.expect(self.rest.call("GET", self.app_path(app) + path, token), 200, tool).body
            extra = {"revisionId": revision} if tool == "revision_show" else {}
            same(rest, self.cli.run(token, [*args, *self.cli_scope(app)]), mcp.tool(tool, self.mcp_scope(app, **extra)), tool)
            if tool == "revision_list":
                check([item["metadata"]["uid"] for item in rest["items"]] == [revision], "시드 리비전 목록 불일치")
        # An out-of-scope target in the caller's organization is refused inside it: one organization row (D-061).
        denied = self.audited("scope-denied", {
            "rest": lambda: self.rest.call("GET", self.app_path("outside") + "/revisions", token),
            "cli": lambda: self.cli.run(token, ["revision", "list", *self.cli_scope("outside")], expected=4),
            "mcp": lambda: mcp.tool("revision_list", self.mcp_scope("outside"), error=True),
        }, [refused("listRevision", "E-RES-001")], actor=token_id)
        return problem("E-RES-001", 404, denied["rest"], denied["cli"], denied["mcp"])

    # 단계 A2: 감사 기록 위치(D-061)

    def audit_placement(self, token, token_id):
        """Where a refused read is audited, and that the audit row does not tell whether the target exists.

        On an organization path the 404 row is the same for an existing target outside the token's scope and a missing
        one (B.13.2: the sameness is asserted on organization paths only). A request naming another organization, existing
        or not, is audited in installation_audit only, with the requester.
        """
        missing_app = dict(self.apps["outside"], id=str(uuid.uuid4()))
        apps = {"existing": self.apps["outside"], "missing": missing_app}
        hidden = self.audited("hidden-app", {
            name: (lambda app=app: self.rest.call("GET", self.app_route(app) + "/revisions", token)) for name, app in apps.items()
        }, [refused("listRevision", "E-RES-001")], actor=token_id)
        app_rows = dict(self.last_rows)
        organizations = {"existing": self.ids["other"], "missing": str(uuid.uuid4())}
        foreign = self.audited("other-organization", {
            name: (lambda org=org: self.rest.call("GET", f"/api/v1/organizations/{org}", self.human))
            for name, org in organizations.items()
        }, [outside("getOrg", "E-RES-001")], actor=self.subject)
        for name, reply in [*hidden.items(), *foreign.items()]:
            check(reply.status == 404 and reply.body.get("code") == "E-RES-001", f"{name} 대상 응답 {reply.status}")
        received = {name: {"orgId": self.org, "projectId": app["project"], "environmentId": app["environment"],
                           "appId": app["id"]} for name, app in apps.items()}
        self.same_rows("hidden-app", app_rows, received, "appId")
        return {"hiddenApp": {name: reply.status for name, reply in hidden.items()},
                "otherOrganization": {name: reply.status for name, reply in foreign.items()}}

    def same_rows(self, label, rows, received, varying):
        """The existing and the missing target leave the same row apart from the received path ID that names them."""
        def normalized(name):
            if len(rows[name]) != 1:
                self.audit_mismatches.append(f"{label}/{name}: 감사 행 {len(rows[name])}개")
                return None
            table, row = rows[name][0]
            fields = json.loads(row["fields"])
            if fields.get("pathIds") != received[name]:
                self.audit_mismatches.append(f"{label}/{name}: 받은 경로 ID와 다름 {fields.get('pathIds')}")
            fields["pathIds"] = {key: value for key, value in (fields.get("pathIds") or {}).items() if key != varying}
            return table, row["action"], row["result"], row["actor"], fields
        existing, missing = normalized("existing"), normalized("missing")
        if existing != missing:
            self.audit_mismatches.append(f"{label}: 있는 대상과 없는 대상의 감사 행이 다름 {existing} / {missing}")

    # 단계 A3: 신원 없는 401의 요약과 경계 있는 토큰의 audit:read (D-061)

    def audit_access(self):
        """A 401 without an identity leaves no row per request: one installation summary row per listener and reason
        counts them, written when its one-minute window closes or the API stops, so drained() checks it. A token with a
        project boundary cannot hold audit:read; an organization-wide one can."""
        path = f"/api/v1/organizations/{self.org}"
        unknown = "cdn_pat_" + secrets.token_urlsafe(32)
        self.scanner.add(unknown)
        flood = {"missing": {}, "malformed": {"Authorization": "Basic " + base64.b64encode(b"probe:probe").decode()},
                 "unknown": {"Authorization": "Bearer " + unknown}}
        self.flood = tuple(flood)
        attempts = self.audited("unauthenticated-flood", {
            reason: (lambda headers=headers: [self.rest.call("GET", path, "", None, headers) for _ in range(3)])
            for reason, headers in flood.items()
        }, [])
        for reason, replies in attempts.items():
            check(all(reply.status == 401 and reply.body.get("code") == "E-AUTH-001" for reply in replies),
                  f"신원 없는 요청({reason}) 응답 {[reply.status for reply in replies]}")
        bodies = {"bounded": {"kind": "pat", "projectRef": self.ids["project"], "scopes": ["audit:read"], "ttlSeconds": 3600},
                  "organization": {"kind": "pat", "scopes": ["audit:read"], "ttlSeconds": 3600}}
        proofs = {name: self.step_up("createToken", request_digest(body), project=body.get("projectRef"))
                  for name, body in bodies.items()}
        issued = self.audited("audit-read-issuance", {
            name: (lambda name=name, body=body: self.rest.call("POST", f"/api/v1/organizations/{self.org}/tokens", self.human, body,
                                                                {"Idempotency-Key": key(), "Codename-Step-Up": proofs[name]}))
            for name, body in bodies.items()
        }, {"bounded": [refused("createToken", "E-REQ-006")], "organization": [allowed("createToken")]}, actor=self.subject)
        check(issued["bounded"].status == 422 and issued["bounded"].body.get("code") == "E-REQ-006",
              f"프로젝트 경계 토큰의 audit:read 발급 응답 {issued['bounded'].status}")
        wide = self.expect(issued["organization"], 201, "조직 전체 토큰의 audit:read 발급").body
        check(wide["token"].startswith("cdn_pat_"), "PAT 형식 불일치")
        self.scanner.add(wide["token"])
        return {"unauthenticated": {reason: [reply.status for reply in replies] for reason, replies in attempts.items()},
                "auditRead": {name: reply.status for name, reply in issued.items()}}

    # 단계 B: 보호 환경 배포 계획과 멱등 재생

    def write_refused(self, mcp, name, arguments):
        """Call a write tool the alpha's MCP does not register (D-063 4); the stage's audit expectation for it is no row."""
        refusal = mcp.disabled(name, arguments)
        self.report["mcpWriteRefused"][name] += 1
        return refusal

    def deploy_plans(self, token, actor, mcp):
        """REST and the CLI plan the deploys of their apps. The read-only MCP profile has no app_deploy, so the third
        plan, the one the human denies, is planned through REST after the MCP attempt left no trace."""
        body = lambda name: {"baseGeneration": 1, "revisionRef": self.apps[name]["revision"]}
        keys = {name: key() for name in ("rest", "cli", "mcp", "denied")}
        create = {
            "rest": lambda: self.expect(self.rest.call("POST", self.app_path("deploy-rest") + "/releases/plan", token,
                                                       body("deploy-rest"), {"Idempotency-Key": keys["rest"]}), 201, "REST 배포 계획").body,
            "cli": lambda: self.cli.run(token, ["app", "deploy", *self.cli_scope("deploy-cli"), "--from-stdin",
                                                "--idempotency-key", keys["cli"]], stdin=json.dumps(body("deploy-cli"))),
            "mcp": lambda: self.write_refused(mcp, "app_deploy", self.mcp_scope("deploy-mcp", **{"Idempotency-Key": keys["mcp"],
                                                                                                 "body": body("deploy-mcp")})),
            "denied": lambda: self.expect(self.rest.call("POST", self.app_path("deploy-mcp") + "/releases/plan", token,
                                                         body("deploy-mcp"), {"Idempotency-Key": keys["denied"]}), 201,
                                          "REST 배포 계획(거부 대상)").body,
        }
        planned = [allowed("planAppDeploy")]
        expect = {"rest": planned, "cli": planned, "mcp": [], "denied": planned}
        plans = self.audited("deploy-plan", create, expect, actor=actor)
        replays = self.audited("deploy-plan-replay", create, expect, actor=actor)
        del plans["mcp"]
        for name, plan in plans.items():
            check(replays[name]["metadata"]["uid"] == plan["metadata"]["uid"], f"{name} 계획 멱등 재생이 다른 계획을 반환")
            check(plan["status"]["phase"] == "AwaitingApproval" and plan["status"]["risk"] == "change"
                  and plan["status"]["requiredApprovals"] == [{"count": 1, "kind": "person"}],
                  f"{name} 보호 환경 change 계획이 사람 승인을 요구하지 않음")
        check(plan_shape(plans["rest"]) == plan_shape(plans["cli"]) == plan_shape(plans["denied"]), "REST·CLI 배포 계획 구조 불일치")
        # Only held-resolution plans carry untrusted review text; any block present must keep its label.
        check(set().union(*map(sources, plans.values())) <= {REVIEW_SOURCE},
              f"계획 비신뢰 블록 출처 레이블 불일치: {[sorted(sources(plan)) for plan in plans.values()]}")
        plan_id = plans["rest"]["metadata"]["uid"]
        same(self.expect(self.rest.call("GET", "/api/v1/change-plans/" + plan_id, token), 200, "계획 조회").body,
             self.cli.run(token, ["plan", "show", plan_id]), mcp.tool("plan_show", {"planId": plan_id}), "plan_show")
        return plans

    def refuse_all(self, label, token, actor, mcp, plan, code, status, *, cli_exit, match=None, local_cli=False):
        """Review and apply one plan through every surface with identical inputs and require the same refusal. The alpha's
        MCP reviews the plan but has no plan_apply (D-063 4)."""
        plan_id = plan["metadata"]["uid"]
        match = match or '"' + plan["status"]["digest"] + '"'

        def rest():
            self.expect(self.rest.call("GET", "/api/v1/change-plans/" + plan_id, token), 200, "적용 전 검토")
            return self.rest.call("POST", f"/api/v1/change-plans/{plan_id}/apply", token, {},
                                  {"If-Match": match, "Idempotency-Key": key()})

        def mcp_apply():
            mcp.tool("plan_show", {"planId": plan_id})
            return self.write_refused(mcp, "plan_apply", {"planId": plan_id, "If-Match": match, "Idempotency-Key": key()})

        server = [REVIEWED, refused("applyChangePlan", code)]
        # A CLI that rejects the reviewed digest locally never reaches the apply endpoint.
        result = self.audited(label, {
            "rest": rest,
            "cli": lambda: self.cli.run(token, ["plan", "apply", plan_id, "--if-match", match, "--yes", "--no-wait"],
                                        expected=cli_exit),
            "mcp": mcp_apply,
        }, {"rest": server, "cli": [REVIEWED] if local_cli else server, "mcp": [REVIEWED]}, actor=actor)
        return problem(code, status, result["rest"], result["cli"], result["mcp"], local_cli=local_cli)

    # 단계 C: 승인 없는 적용과 오래된 If-Match

    def refused_applies(self, token, actor, mcp, plan):
        before = self.operations(actor)
        report = {"withoutApproval": self.refuse_all("apply-without-approval", token, actor, mcp, plan, "E-APPROVAL-001", 403,
                                                     cli_exit=7),
                  "staleIfMatch": self.refuse_all("apply-stale-if-match", token, actor, mcp, plan, "E-PLAN-001", 412, cli_exit=5,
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
        tools = mcp.tools()
        names = {tool["name"] for tool in tools}
        # This session explicitly selects the read-only toolset.
        writes = sorted(tool["name"] for tool in tools if not (tool.get("annotations") or {}).get("readOnlyHint"))
        check("plan_show" in names and not writes and not names & {"app_deploy", "plan_apply", "release_rollback"},
              f"알파 MCP 도구 목록에 쓰기 도구 {writes or sorted(names & {'app_deploy', 'plan_apply', 'release_rollback'})}")
        check(not [name for name in names if "approval" in name or "token" in name], "MCP 사람 전용 도구 노출")
        self.decide(plans["rest"], approvals["rest"], False)
        self.decide_cli(plans["cli"], approvals["cli"], token, False)
        self.decide(plans["denied"], approvals["denied"], True)
        # A separate pending plan keeps the REST denial and its later apply refusal intact.
        app = "deploy-mcp"
        body = {"baseGeneration": 1, "revisionRef": self.apps[app]["revision"]}
        cli_denied = self.expect(self.rest.call("POST", self.app_path(app) + "/releases/plan", token, body,
                                                {"Idempotency-Key": key()}), 201, "CLI 거부 대상 계획").body
        plan_id = cli_denied["metadata"]["uid"]
        check(plan_id != plans["denied"]["metadata"]["uid"] and cli_denied["status"]["phase"] == "AwaitingApproval",
              "CLI 거부 대상에 별도의 승인 대기 계획이 없음")
        page = self.human_call("GET", f"/api/v1/organizations/{self.org}/approvals")
        cli_approval = [item["metadata"]["uid"] for item in page["items"] if item["spec"]["planRef"] == plan_id]
        check(len(cli_approval) == 1, "CLI 거부 대상 승인 건수 불일치")
        self.decide_cli(cli_denied, cli_approval[0], token, True)
        return approvals, {"aiApproveStatus": refused.status, "aiApproveCode": refused.body.get("code"), "mcpTools": len(names),
                           "mcpWriteTools": writes}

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

    def decide_cli(self, plan, approval, token, deny):
        action = "deny" if deny else "approve"
        operation = action + "Approval"
        plan_id, digest = plan["metadata"]["uid"], plan["status"]["digest"]
        args = ["approval", action, "--org-id", self.org, "--approval-id", approval, "--if-match",
                '"' + digest + '"', "--idempotency-key", key(), "--totp-stdin"]
        totp = self.totp.code()
        decided = self.audited("cli-approval-" + action, {
            "cli": lambda: self.cli.run(self.human, args, stdin=totp),
        }, [allowed("getApproval"), *STEP_UP_AUDIT, allowed(operation)], actor=self.subject)["cli"]
        approval_phase, plan_phase = ("Denied", "Denied") if deny else ("Approved", "Ready")
        check(decided["metadata"]["uid"] == approval and decided["spec"]["planRef"] == plan_id
              and decided["spec"]["planDigest"] == digest and decided["status"]["phase"] == approval_phase
              and decided["status"]["actorRef"] == self.subject and decided["status"].get("decidedAt"),
              f"{operation} CLI 결정 응답 불일치")
        equivalent(self.human_call("GET", f"/api/v1/organizations/{self.org}/approvals/{approval}"), decided, path="cli")
        reviewed = self.expect(self.rest.call("GET", "/api/v1/change-plans/" + plan_id, token), 200,
                               "CLI 결정 이후 계획 조회").body
        check(reviewed["status"]["phase"] == plan_phase, f"{operation} CLI 결정 이후 계획 단계 불일치")
        self.report["humanCLI"]["approval " + action] = {"approvalId": approval, "planId": plan_id,
                                                         "phase": approval_phase, "planPhase": plan_phase}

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
        first = self.audited("approved-apply", {"rest": rest_apply, "cli": cli_apply}, expect, actor=actor)
        replay = self.audited("approved-apply-replay", {"rest": rest_apply, "cli": cli_apply}, expect, actor=actor)
        operation = self.expect(first["rest"], 202, "REST 승인 적용").body
        check(self.expect(replay["rest"], 202, "REST 적용 재생").body["metadata"]["uid"] == operation["metadata"]["uid"]
              and replay["cli"]["metadata"]["uid"] == first["cli"]["metadata"]["uid"], "적용 재생이 다른 작업을 반환")
        check(self.operations(actor) == before + 2, "승인된 두 적용의 작업 수 불일치")
        denied = self.refuse_all("apply-denied-plan", token, actor, mcp, plans["denied"], "E-PLAN-007", 403, cli_exit=3)
        check(self.operations(actor) == before + 2, "거부된 계획 적용이 작업을 만듦")
        op = operation["metadata"]["uid"]
        same(self.expect(self.rest.call("GET", "/api/v1/operations/" + op, token), 200, "작업 조회").body,
             self.cli.run(token, ["operation", "show", op]), mcp.tool("operation_show", {"operationId": op}), "operation_show")
        release = self.expect(self.rest.call("GET", self.app_path("deploy-rest") + "/releases/" + op, token), 200, "릴리스 조회").body
        same(release, self.cli.run(token, ["release", "show", op, *self.cli_scope("deploy-rest")]),
             mcp.tool("release_show", self.mcp_scope("deploy-rest", releaseId=op)), "release_show")
        check(release["spec"]["revisionRef"] == self.apps["deploy-rest"]["revision"], "릴리스 리비전 불일치")
        return {"operations": [op, first["cli"]["metadata"]["uid"]], "deniedPlan": denied}

    def mcp_approved_deploy(self, mcp, actor):
        app = "deploy-write"
        body = {"baseGeneration": 1, "revisionRef": self.apps[app]["revision"]}
        plan = self.audited("mcp-write-plan", {"mcp": lambda: mcp.tool(
            "app_deploy", self.mcp_scope(app, **{"Idempotency-Key": key(), "body": body}))},
            [allowed("planAppDeploy")], actor=actor)["mcp"]
        uid, digest = plan["metadata"]["uid"], plan["status"]["digest"]
        check(plan["status"]["phase"] == "AwaitingApproval", "MCP 보호 환경 배포가 사람 승인 없이 열림")
        approvals = self.human_call("GET", f"/api/v1/organizations/{self.org}/approvals")["items"]
        matching = [row["metadata"]["uid"] for row in approvals if row["spec"]["planRef"] == uid]
        check(len(matching) == 1, "MCP 배포 계획의 승인 참조가 하나가 아님")
        self.decide(plan, matching[0], False)
        before = self.operations(actor)
        args = {"planId": uid, "If-Match": '"' + digest + '"', "Idempotency-Key": key()}
        operation = self.audited("mcp-write-apply", {"mcp": lambda: mcp.tool("plan_apply", args)},
                                 [REVIEWED, allowed("applyChangePlan")], actor=actor)["mcp"]
        op = operation["metadata"]["uid"]
        check(operation["spec"]["planRef"] == uid and self.operations(actor) == before + 1, "MCP 승인 적용의 작업 결속 불일치")
        return op

    # 단계 F: 비보호 환경 되돌리기와 AI 동시 작업 상한

    def rollbacks(self, token, actor, mcp, write_mcp):
        """REST, CLI and write-enabled MCP fill the AI token's three active operation slots."""
        body = lambda name: {"baseGeneration": 1, "placementRef": self.apps[name]["placement"]}
        keys = {name: key() for name in ("rest", "cli", "mcp", "third")}
        plans = self.audited("rollback-plan", {
            "rest": lambda: self.expect(self.rest.call("POST", self.app_path("rollback-rest") + "/releases/rollback/plan", token,
                                                       body("rollback-rest"), {"Idempotency-Key": keys["rest"]}),
                                        201, "REST 되돌리기 계획").body,
            "cli": lambda: self.cli.run(token, ["release", "rollback", *self.cli_scope("rollback-cli"), "--from-stdin",
                                                "--idempotency-key", keys["cli"]], stdin=json.dumps(body("rollback-cli"))),
            "mcp": lambda: self.write_refused(mcp, "release_rollback", self.mcp_scope("rollback-mcp", **{
                "Idempotency-Key": keys["mcp"], "body": body("rollback-mcp")})),
            "third": lambda: write_mcp.tool("release_rollback", self.mcp_scope("rollback-mcp", **{
                "Idempotency-Key": keys["third"], "body": body("rollback-mcp")})),
        }, {"rest": [allowed("planReleaseRollback")], "cli": [allowed("planReleaseRollback")], "mcp": [],
            "third": [allowed("planReleaseRollback")]}, actor=actor)
        del plans["mcp"]
        for name, plan in plans.items():
            check(plan["status"]["phase"] == "Ready" and plan["status"]["requiredApprovals"] == [],
                  f"{name} 비보호 환경 되돌리기가 승인 대기로 남음")
        check(plan_shape(plans["rest"]) == plan_shape(plans["cli"]) == plan_shape(plans["third"]), "되돌리기 계획 구조 불일치")
        before = self.operations(actor)
        match = lambda name: '"' + plans[name]["status"]["digest"] + '"'
        uid = lambda name: plans[name]["metadata"]["uid"]
        applied = self.audited("rollback-apply", {
            "rest": lambda: self.rest.call("POST", f"/api/v1/change-plans/{uid('rest')}/apply", token, {},
                                           {"If-Match": match("rest"), "Idempotency-Key": key()}),
            "cli": lambda: self.cli.run(token, ["plan", "apply", uid("cli"), "--if-match", match("cli"), "--yes", "--no-wait"]),
            "mcp": lambda: self.write_refused(mcp, "plan_apply", {"planId": uid("third"), "If-Match": match("third"),
                                                                  "Idempotency-Key": key()}),
            "third": lambda: write_mcp.tool("plan_apply", {"planId": uid("third"), "If-Match": match("third"),
                                                              "Idempotency-Key": key()}),
        }, {"rest": [allowed("applyChangePlan")], "cli": [REVIEWED, allowed("applyChangePlan")], "mcp": [],
            "third": [REVIEWED, allowed("applyChangePlan")]}, actor=actor)
        operations = [self.expect(applied["rest"], 202, "REST 되돌리기 적용").body, applied["cli"],
                      applied["third"]]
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
        limited = self.refuse_all("apply-active-limit", token, actor, mcp, spare, "E-AI-003", 429, cli_exit=1)
        check(self.operations(actor) == before + 3, "상한 초과 적용이 작업을 만듦")
        return spare, {"operations": [item["metadata"]["uid"] for item in operations], "activeLimit": limited}

    # 단계 G: 조직 AI 쓰기 중지(킬 스위치)의 표면 대조

    def organization_generation(self):
        """disableAI and enableAI compare against the organization policy generation getOrg exposes as rv-N. Switching AI
        writes leaves it unchanged (D-048 보강)."""
        version = self.human_call("GET", f"/api/v1/organizations/{self.org}")["metadata"]["resourceVersion"]
        check(version.startswith("rv-"), f"조직 resourceVersion 형식 불일치 {version}")
        return int(version.removeprefix("rv-"))

    def switch_ai(self, action, base, idempotency, token=None, proof=None):
        headers = {"Idempotency-Key": idempotency}
        if proof:
            headers["Codename-Step-Up"] = proof
        return self.rest.call("POST", f"/api/v1/organizations/{self.org}/ai/{action}", token or self.human,
                              {"baseGeneration": base}, headers)

    def cli_switch_ai(self, action, base, idempotency, *, proof=None, expected=0):
        args = ["ai", action, "--org-id", self.org, "--idempotency-key", idempotency]
        body = json.dumps({"baseGeneration": base})
        if proof is None:
            return self.cli.run(self.human, [*args, "--from-stdin"], stdin=body, expected=expected)
        with TemporaryDirectory(dir=self.home) as directory:
            request = Path(directory) / "request.json"
            request.write_text(body)
            return self.cli.run(self.human, [*args, "--request-file", request, "--step-up-stdin"],
                                stdin=proof, expected=expected)

    def operation_list(self, token, mcp):
        """The AI token lists the operations of its own organization and project on all three surfaces."""
        rest = self.expect(self.rest.call("GET", "/api/v1/operations", token), 200, "작업 목록").body
        same(rest, self.cli.run(token, ["operation", "list"]), mcp.tool("operation_list", {}), "operation_list")
        return {item["metadata"]["uid"]: (item["status"]["phase"], item["status"].get("reason")) for item in rest["items"]}

    def human_plan(self):
        """A deploy plan the human makes before the switch, read back as the human sees it."""
        body = {"baseGeneration": 1, "revisionRef": self.apps["deploy-mcp"]["revision"]}
        created = self.audited("kill-switch-human-plan", {
            "rest": lambda: self.human_call("POST", self.app_path("deploy-mcp") + "/releases/plan", body,
                                            {"Idempotency-Key": key()}, status=201)},
            [allowed("planAppDeploy")], actor=self.subject)["rest"]
        return self.human_call("GET", "/api/v1/change-plans/" + created["metadata"]["uid"])

    def kill_switch(self, deploy_token, deploy_actor, deploy_mcp, rollback_token, rollback_actor, rollback_mcp, spare,
                    ai_operations):
        """Disable and re-enable organization AI writes through CLI and compare their REST replays.

        D-048 보강/정정: the switch stops AI writes only. The policy generation stays, reads keep working, the AI plans not
        yet applied become Stale(ai-disabled) and stay closed after re-enabling, and a human plan does not change.
        Requests that overlap the switch are the REST unit's interleaving tests."""
        plan_id, match = spare["metadata"]["uid"], '"' + spare["status"]["digest"] + '"'
        before = self.operations(rollback_actor)
        queued = self.operation_list(deploy_token, deploy_mcp)
        check(all(queued.get(uid) == ("Queued", None) for uid in ai_operations), f"중지 전 AI 작업 상태 불일치 {queued}")
        human_plan = self.human_plan()
        base = self.organization_generation()
        # The switch is a human-session action: AI tokens get the hidden-resource answer before any side effect, and the
        # refusal is audited in their own organization.
        ai_attempts = self.audited("kill-switch-ai-caller", {
            "disable": lambda: self.switch_ai("disable", base, key(), deploy_token),
            "enable": lambda: self.switch_ai("enable", base, key(), deploy_token, "A" * 43),
        }, {"disable": [refused("disableAI", "E-RES-001")], "enable": [refused("enableAI", "E-RES-001")]}, actor=deploy_actor)
        for action, reply in ai_attempts.items():
            check(reply.status == 404 and reply.body.get("code") == "E-RES-001", f"AI 토큰 {action}AI 응답 {reply.status}")
        disable_key = key()
        disable_started = datetime.now(timezone.utc)
        disabled = self.audited("kill-switch-disable", {"cli": lambda: self.cli_switch_ai("disable", base, disable_key)},
                                [allowed("disableAI")], actor=self.subject)["cli"]
        disable_finished = datetime.now(timezone.utc)
        disable_id = self.last_rows["cli"][0][1]["requestId"] if self.last_rows["cli"] else None
        check(disabled == {"disabled": True, "policyGeneration": base}, f"AI 쓰기 중지 응답 불일치 {disabled}")
        # A replay is a request of its own and is audited with its own request ID.
        replayed = self.audited("kill-switch-disable-replay", {
            "rest": lambda: self.switch_ai("disable", base, disable_key),
            "cli": lambda: self.cli_switch_ai("disable", base, disable_key),
        }, [allowed("disableAI")], actor=self.subject)
        equivalent(disabled, self.expect(replayed["rest"], 200, "AI 쓰기 중지 재생").body, path="rest")
        equivalent(disabled, replayed["cli"], path="cli")
        disable_cli_id = self.last_rows["cli"][0][1]["requestId"] if self.last_rows["cli"] else None
        other = self.audited("kill-switch-other-base", {
            "rest": lambda: self.switch_ai("disable", base + 1, key()),
            "cli": lambda: self.cli_switch_ai("disable", base + 1, key(), expected=5),
        }, [refused("disableAI", "E-PLAN-003")], actor=self.subject)
        self.report["humanCLI"]["ai disable"] = {
            "requestId": disable_id,
            "replayRequestId": disable_cli_id,
            "staleGeneration": self.human_problem("E-PLAN-003", 409, other),
        }
        check(self.organization_generation() == base, "AI 쓰기 중지가 정책 세대를 바꿈")
        cancelled = self.operation_list(deploy_token, deploy_mcp)
        check(all(cancelled.get(uid) == ("Cancelled", "ai-disabled") for uid in ai_operations),
              f"중지가 대기 중 AI 작업을 취소하지 않음 {cancelled}")
        body = {"baseGeneration": 1, "revisionRef": self.apps["deploy-mcp"]["revision"]}
        planned = self.audited("kill-switch-plan", {
            "rest": lambda: self.rest.call("POST", self.app_path("deploy-mcp") + "/releases/plan", deploy_token, body,
                                           {"Idempotency-Key": key()}),
            "cli": lambda: self.cli.run(deploy_token, ["app", "deploy", *self.cli_scope("deploy-mcp"), "--from-stdin"],
                                        stdin=json.dumps(body), expected=3),
            "mcp": lambda: self.write_refused(deploy_mcp, "app_deploy",
                                              self.mcp_scope("deploy-mcp", **{"Idempotency-Key": key(), "body": body})),
        }, {"rest": [refused("planAppDeploy", "E-AI-001")], "cli": [refused("planAppDeploy", "E-AI-001")], "mcp": []},
            actor=deploy_actor)
        # Reading a plan stays allowed while AI writes are disabled, and every surface shows the AI plan closed.
        reviewed = self.audited("kill-switch-review", {
            "rest": lambda: self.expect(self.rest.call("GET", "/api/v1/change-plans/" + plan_id, rollback_token), 200,
                                        "중지 중 계획 조회").body,
            "cli": lambda: self.cli.run(rollback_token, ["plan", "show", plan_id]),
            "mcp": lambda: rollback_mcp.tool("plan_show", {"planId": plan_id}),
        }, [REVIEWED], actor=rollback_actor)
        same(reviewed["rest"], reviewed["cli"], reviewed["mcp"], "plan_show")
        closed = reviewed["rest"]
        stale = [item for item in closed["status"]["conditions"] if item["type"] == "Stale"]
        check(closed["status"]["phase"] == "Stale"
              and [(item["status"], item["reason"]) for item in stale] == [("True", "ai-disabled")],
              f"중지가 AI 계획을 Stale(ai-disabled)로 닫지 않음: {closed['status']['phase']} {closed['status']['conditions']}")
        stale_at = datetime.fromisoformat(stale[0]["lastTransitionTime"].replace("Z", "+00:00"))
        check(disable_started <= stale_at <= disable_finished, "Stale 전환 시각이 최초 AI 쓰기 중지 요청과 일치하지 않음")
        # Authorization refuses the AI write before the plan's state is checked, and the CLI reaches it after its review.
        applied = self.audited("kill-switch-apply", {
            "rest": lambda: self.rest.call("POST", f"/api/v1/change-plans/{plan_id}/apply", rollback_token, {},
                                           {"If-Match": match, "Idempotency-Key": key()}),
            "cli": lambda: self.cli.run(rollback_token, ["plan", "apply", plan_id, "--if-match", match, "--yes", "--no-wait"],
                                        expected=3),
            "mcp": lambda: self.write_refused(rollback_mcp, "plan_apply",
                                              {"planId": plan_id, "If-Match": match, "Idempotency-Key": key()}),
        }, {"rest": [refused("applyChangePlan", "E-AI-001")], "cli": [REVIEWED, refused("applyChangePlan", "E-AI-001")],
            "mcp": []}, actor=rollback_actor)
        read = self.expect(self.rest.call("GET", self.app_path("deploy-mcp") + "/revisions", deploy_token), 200, "중지 중 조회")
        same(read.body, self.cli.run(deploy_token, ["revision", "list", *self.cli_scope("deploy-mcp")]),
             deploy_mcp.tool("revision_list", self.mcp_scope("deploy-mcp")), "revision_list")
        check(self.operations(rollback_actor) == before, "AI 쓰기 중지 중 작업이 생김")
        # Re-enabling needs a step-up proof bound to the organization and the exact request body.
        unproven = self.audited("kill-switch-enable-unproven", {
            "rest": lambda: self.switch_ai("enable", base, key(), proof="A" * 43),
            "cli": lambda: self.cli_switch_ai("enable", base, key(), proof="A" * 43, expected=3),
        }, [refused("enableAI", "E-AUTH-003")], actor=self.subject)
        refused_enable = self.human_problem("E-AUTH-003", 403, unproven)
        proof = self.step_up("enableAI", request_digest({"baseGeneration": base}), target=self.org)
        enable_key = key()
        enabled_cli = self.audited("kill-switch-enable", {
            "cli": lambda: self.cli_switch_ai("enable", base, enable_key, proof=proof),
        }, [allowed("enableAI")], actor=self.subject)["cli"]
        enable_cli_id = self.last_rows["cli"][0][1]["requestId"] if self.last_rows["cli"] else None
        enabled = self.audited("kill-switch-enable-replay", {
            "rest": lambda: self.switch_ai("enable", base, enable_key, proof=proof),
        }, [allowed("enableAI")], actor=self.subject)["rest"]
        check(self.expect(enabled, 200, "AI 쓰기 재개 재생").body == {"disabled": False, "policyGeneration": base},
              f"AI 쓰기 재개 응답 불일치 {enabled.body}")
        equivalent(enabled.body, enabled_cli, path="cli")
        self.report["humanCLI"]["ai enable"] = {"requestId": enable_cli_id, "replayRequestId": enabled.request_id,
                                                "unproven": refused_enable}
        check(self.organization_generation() == base, "AI 쓰기 재개가 정책 세대를 바꿈")
        check(self.operation_list(deploy_token, deploy_mcp) == cancelled, "재개가 취소된 작업을 되살림")
        # Re-enabling does not reopen the closed plan: its apply is refused as stale on every surface.
        reapplied = self.audited("kill-switch-closed-apply", {
            "rest": lambda: self.rest.call("POST", f"/api/v1/change-plans/{plan_id}/apply", rollback_token, {},
                                           {"If-Match": match, "Idempotency-Key": key()}),
            "cli": lambda: self.cli.run(rollback_token, ["plan", "apply", plan_id, "--if-match", match, "--yes", "--no-wait"],
                                        expected=5),
            "mcp": lambda: self.write_refused(rollback_mcp, "plan_apply",
                                              {"planId": plan_id, "If-Match": match, "Idempotency-Key": key()}),
        }, {"rest": [refused("applyChangePlan", "E-PLAN-003")], "cli": [REVIEWED, refused("applyChangePlan", "E-PLAN-003")],
            "mcp": []}, actor=rollback_actor)
        check(self.expect(self.rest.call("GET", "/api/v1/change-plans/" + plan_id, rollback_token), 200,
                          "재개 뒤 계획 조회").body == closed, "재개가 닫힌 AI 계획을 바꿈")
        check(self.operations(rollback_actor) == before, "닫힌 AI 계획 적용이 작업을 만듦")
        check(self.human_call("GET", "/api/v1/change-plans/" + human_plan["metadata"]["uid"]) == human_plan,
              "킬 스위치가 사람의 계획을 바꿈")
        return {"aiCaller": {action: reply.status for action, reply in ai_attempts.items()},
                "switch": {"disable": disable_id, "enable": enable_cli_id, "policyGeneration": base,
                           "otherBase": other["rest"].body["code"], "unproven": unproven["rest"].body["code"]},
                "cancelled": sorted(ai_operations),
                "audit": self.audit_parity(deploy_token, deploy_mcp, {"disableAI": [disable_id, replayed["rest"].request_id, disable_cli_id],
                                                                 "enableAI": [enable_cli_id, enabled.request_id]},
                                           {deploy_actor, rollback_actor}),
                "plan": problem("E-AI-001", 403, planned["rest"], planned["cli"], planned["mcp"]),
                "review": {"phase": closed["status"]["phase"], "reason": stale[0]["reason"],
                           "lastTransitionTime": stale[0]["lastTransitionTime"]},
                "apply": problem("E-AI-001", 403, applied["rest"], applied["cli"], applied["mcp"]),
                "closedApply": problem("E-PLAN-003", 409, reapplied["rest"], reapplied["cli"], reapplied["mcp"]),
                "humanPlan": human_plan["status"]["phase"]}

    def human_problem(self, code, status, replies):
        rest, cli = replies["rest"], replies["cli"]
        check(rest.status == status and rest.body.get("code") == code and rest.body.get("requestId") == rest.request_id,
              f"REST 문제 {rest.status}/{rest.body.get('code')}, 예상 {status}/{code}")
        check(cli.get("status") == status and cli.get("code") == code,
              f"CLI 문제 {cli.get('status')}/{cli.get('code')}, 예상 {status}/{code}")
        ids = [rest.request_id, cli["requestId"]]
        check(len({uuid.UUID(value) for value in ids}) == 2, "REST·CLI 요청 추적 ID 재사용")
        for surface, request_id in zip(("rest", "cli"), ids, strict=True):
            matching = [row["requestId"] for table, row in self.last_rows[surface]
                        if table == "events" and row["result"] == "denied"]
            check(matching == [request_id], f"{surface}: 문제 응답의 요청 ID와 조직 거부 감사 행 불일치")
        return {"code": code, "status": status, "requestIds": ids}

    def audit_parity(self, ai_token, ai_mcp, switched, tokens):
        """The human audit view lists each switch on REST and CLI with its requester, and the refusals decided in the
        organization: the plan-service and AI-policy denials of change-plan applies (D-061) with the token that asked
        (B.13.3). AI callers get the hidden-resource answer."""
        path = f"/api/v1/organizations/{self.org}/audit?action="
        for action, ids in switched.items():
            rest = self.human_call("GET", path + action)
            equivalent(rest, self.cli.run(self.human, ["audit", "list", "--org-id", self.org, "--action", action]), None, "cli")
            check(len(set(ids)) == len(ids), f"{action} 요청 추적 ID 재사용")
            rows = Counter((item["requestId"], item["action"], item["result"], item.get("actorRef")) for item in rest["items"]
                           if item["requestId"] in ids)
            check(rows == Counter((request_id, action, "allowed", self.subject) for request_id in ids),
                  f"{action} 감사 목록 불일치 {rows}")
        applies = self.human_call("GET", path + "applyChangePlan")["items"]
        denied = [item for item in applies if item["result"] == "denied"]
        codes = Counter(item.get("code") for item in denied)
        # REST and the CLI reach the apply endpoint for each refusal, except that the CLI refuses a stale If-Match itself.
        # E-AI-001 is the apply during the switch and E-PLAN-003 the apply of the plan it closed, after re-enabling. The
        # alpha's MCP has no plan_apply (D-063 4).
        wanted = Counter({"E-APPROVAL-001": 2, "E-PLAN-001": 1, "E-PLAN-007": 2, "E-AI-003": 2, "E-AI-001": 2, "E-PLAN-003": 2})
        if codes != wanted:
            self.audit_mismatches.append(f"listAudit applyChangePlan 거부 코드 {dict(codes)}, 예상 {dict(wanted)}")
        for item in denied:
            if item.get("actorRef") not in tokens:
                self.attribution.append(f"listAudit applyChangePlan {item.get('code')}: actorRef {item.get('actorRef') or '없음'}")
        hidden = self.rest.call("GET", path + "disableAI", ai_token)
        listed = ai_mcp.disabled("audit_list", {"orgId": self.org, "action": "disableAI"})
        check(hidden.status == 404 and hidden.body.get("code") == "E-RES-001" and listed["code"] == "E-MCP-001",
              f"AI 토큰의 감사 목록 응답 {hidden.status}/{listed.get('code')}")
        return {"actions": sorted(switched), "aiStatus": hidden.status}

    # 단계 H: 토큰 폐기의 세 표면 동시 반영

    def revocation(self, token, token_id, mcp, survivor, survivor_id):
        digest = self.fixture.ask("revokeIntent", token=token_id)["digest"]
        proof = self.step_up("revokeToken", digest, target=token_id)
        revoked = self.human_call("POST", f"/api/v1/organizations/{self.org}/tokens/{token_id}/revoke", {},
                                  {"Idempotency-Key": key(), "Codename-Step-Up": proof})
        check(revoked["uid"] == token_id and revoked.get("revokedAt"), "토큰 폐기 응답 불일치")
        # A revoked organization token's first 401 in a ten-minute window is written to that organization's audit before
        # the answer. The later ones in the window are counted and written as one more row when the window closes or the
        # API stops (AUDR-003 정정), which drained() checks. Both rows name the token (B.13.3).
        self.first_events, self.revoked_token, self.revoked_secret = True, token_id, token
        try:
            denied = self.audited("revoked-token", {
                "rest": lambda: self.rest.call("GET", self.app_path("rollback-mcp") + "/revisions", token),
                "cli": lambda: self.cli.run(token, ["revision", "list", *self.cli_scope("rollback-mcp")], expected=3),
                "mcp": lambda: mcp.tool("revision_list", self.mcp_scope("rollback-mcp"), error=True),
            }, {"rest": [("events", "authenticationFailure", "denied", "E-AUTH-001")], "cli": [], "mcp": []}, actor=token_id)
        finally:
            self.first_events = False
        summary = self.human_call("GET", f"/api/v1/organizations/{self.org}/audit?action=authenticationFailure")["items"]
        counted = [(item["result"], item.get("code"), item.get("count")) for item in summary]
        if counted != [("denied", "E-AUTH-001", 1)]:
            self.audit_mismatches.append(f"폐기 토큰 첫 사건 행 {counted}, 예상 [('denied', 'E-AUTH-001', 1)]")
        for item in summary:
            if item.get("actorRef") != token_id:
                self.attribution.append(f"listAudit authenticationFailure: actorRef {item.get('actorRef') or '없음'}, 예상 {token_id}")
        self.expect(self.rest.call("GET", self.app_path("rollback-mcp") + "/revisions", survivor), 200, "남은 토큰 조회")
        path = f"/api/v1/organizations/{self.org}/tokens?kind=ai"
        tokens = self.human_call("GET", path)
        equivalent(tokens, self.cli.run(self.human, ["token", "list", "--org-id", self.org, "--kind", "ai"]), None, "cli")
        state = {item["uid"]: bool(item.get("revokedAt")) for item in tokens["items"]}
        check(state == {token_id: True, survivor_id: False}, f"토큰 목록의 폐기 상태 불일치 {state}")
        hidden = self.rest.call("GET", path, survivor)
        check(hidden.status == 404 and hidden.body.get("code") == "E-RES-001", f"AI 토큰의 토큰 목록 응답 {hidden.status}")
        return dict(problem("E-AUTH-001", 401, denied["rest"], denied["cli"], denied["mcp"]),
                    listed={"revoked": token_id, "active": survivor_id, "aiStatus": hidden.status}, summary=counted)

    def revoke_cli(self, token, token_id):
        args = ["token", "revoke", "--org-id", self.org, "--token-id", token_id, "--totp-stdin", "--idempotency-key", key()]
        totp = self.totp.code()
        revoked = self.audited("cli-token-revoke", {
            "cli": lambda: self.cli.run(self.human, args, stdin=totp),
        }, STEP_UP_AUDIT + [allowed("revokeToken")], actor=self.subject)["cli"]
        check(revoked["uid"] == token_id and revoked["kind"] == "ai" and revoked.get("revokedAt"),
              "CLI 토큰 폐기 응답 불일치")
        tokens = self.human_call("GET", f"/api/v1/organizations/{self.org}/tokens?kind=ai")["items"]
        check(any(item["uid"] == token_id and all(item.get(field) == value for field, value in revoked.items())
                  for item in tokens), "CLI 폐기 토큰의 REST 목록 메타데이터 불일치")
        denied = self.rest.call("GET", self.app_path("rollback-mcp") + "/revisions", token)
        check(denied.status == 401 and denied.body.get("code") == "E-AUTH-001", "CLI 폐기 토큰이 계속 조회 가능")
        self.report["humanCLI"]["token revoke"] = {"tokenId": token_id, "revokedAt": revoked["revokedAt"],
                                                    "restStatus": denied.status}

    def run(self):
        started = time.monotonic()
        self.bootstrap()
        deploy_token, deploy_id = self.issue_ai_token()
        deploy_mcp = self.mcp(deploy_token)
        report = self.report
        report["scopeDenied"] = self.reads(deploy_token, deploy_id, deploy_mcp)
        report["auditPlacement"] = self.audit_placement(deploy_token, deploy_id)
        report["auditAccess"] = self.audit_access()
        plans = self.deploy_plans(deploy_token, deploy_id, deploy_mcp)
        report["refused"] = self.refused_applies(deploy_token, deploy_id, deploy_mcp, plans["rest"])
        approvals, report["humanOnly"] = self.approvals(plans, deploy_token, deploy_mcp)
        report["approved"] = self.approved_applies(deploy_token, deploy_id, deploy_mcp, plans, approvals)
        deploy_write = self.mcp(deploy_token, "read,deploy")
        try:
            mcp_operation = self.mcp_approved_deploy(deploy_write, deploy_id)
        finally:
            deploy_write.close()
        report["approved"]["operations"].append(mcp_operation)
        rollback_token, rollback_id = self.issue_ai_token(cli=True)
        rollback_mcp = self.mcp(rollback_token)
        rollback_write = self.mcp(rollback_token, "read,deploy")
        try:
            spare, report["rollback"] = self.rollbacks(rollback_token, rollback_id, rollback_mcp, rollback_write)
        finally:
            rollback_write.close()
        report["mcpWriteJourney"] = {"approvedDeployment": mcp_operation, "rollback": report["rollback"]["operations"][2]}
        report["killSwitch"] = self.kill_switch(deploy_token, deploy_id, deploy_mcp, rollback_token, rollback_id, rollback_mcp,
                                                spare, report["approved"]["operations"] + report["rollback"]["operations"])
        report["revoked"] = self.revocation(rollback_token, rollback_id, rollback_mcp, deploy_token, deploy_id)
        self.revoke_cli(deploy_token, deploy_id)
        rollback_mcp.close()
        deploy_mcp.close()
        audit = self.fixture.ask("audit", after=0)
        self.scanner.clean(json.dumps(audit), "감사 기록")
        report["auditEvents"] = {"tenant": len(audit["events"]), "installation": len(audit["installation"])}
        self.sweep(audit)
        report["totpSteps"] = len(self.totp.steps)
        report["cliRuns"] = self.cli.runs
        report["elapsed_s"] = round(time.monotonic() - started, 1)
        return report


    def sweep(self, audit):
        """After the journey: no other organization's audit gained a row, and every row written after the bootstrap,
        when each request has a session or token, names its requester (B.13.3). Rows missing one are grouped by shape;
        the stage checks already name the expected subject where a stage made them."""
        for row in audit["elsewhere"]:
            self.audit_mismatches.append(f"다른 조직 감사에 행 {self.shape('elsewhere', row)}")
        missing = Counter(self.shape(table, row) for table in ("events", "installation") for row in audit[table]
                          if row["id"] > self.journey_start[table] and not row["actor"] and not self.anonymous(table, row)
                          and row["action"] not in RUN_ACTIONS)
        for shape, count in sorted(missing.items(), key=lambda item: [value or "" for value in item[0]]):
            self.attribution.append(f"주체 없는 감사 행 {list(shape)} {count}건")

    @staticmethod
    def anonymous(table, row):
        """The summary of 401s without an identity is the one audit row with no requester (D-061 AUD-005 정정)."""
        fields = json.loads(row["fields"])
        return table == "installation" and row["action"] == "authenticationFailure" and "credentialRef" not in fields

    def lifecycle(self, label, expected):
        """Read the rows written since the last read and require the API's run rows among them to be expected, in order.

        The other rows go to the evidence under label, and none may be in another organization's audit. Returns the run
        rows with their fields.
        """
        late = self.audit_rows()
        runs, self.runs = [(row, json.loads(row["fields"])) for row in self.runs], []
        actions = [row["action"] for row, _ in runs]
        self.report["runs"][label] = actions
        if actions != expected:
            self.audit_mismatches.append(f"{label}: API 집계 행 {actions}, 예상 {expected}")
        self.report["audit"][label] = ordered(self.shape(table, row) for table, row in late)
        for table, row in late:
            if table == "elsewhere":
                self.audit_mismatches.append(f"{label}: 다른 조직 감사에 행 {self.shape(table, row)}")
        started = [fields.get("startedAt") for row, fields in runs if row["action"] == RUN_STARTED]
        if started:
            self.started = started[-1]
        return runs

    def drained(self):
        """Judge the 401 summaries once the API has stopped cleanly and written its open windows (AUDR-003 정정).

        The first process wrote its start row and, after the windows, its stop row. Each flood without an identity
        leaves one installation row for its listener and reason, counting its three attempts and naming no requester.
        The revoked token's window holds one more organization row after the first event, for its two later 401s, so
        the window has two rows, and that row names the token (B.13.3).
        """
        self.lifecycle("clean-stop", [RUN_STARTED, RUN_STOPPED])
        summaries = [(table, row, json.loads(row["fields"])) for table, row in self.windowed]
        flood = Counter(str((fields.get("reason"), fields.get("listener"), fields.get("count"), row["actor"]))
                        for table, row, fields in summaries if self.anonymous(table, row) and fields.get("reason") in self.flood)
        wanted = Counter(str((reason, "management", 3, "")) for reason in self.flood)
        if flood != wanted:
            self.audit_mismatches.append(f"신원 없는 401 요약 {sorted(flood.elements())}, 예상 {sorted(wanted.elements())}")
        revoked = [(table, row, fields) for table, row, fields in summaries if fields.get("credentialRef") == self.revoked_token]
        counts = [(table, fields.get("count")) for table, _, fields in revoked]
        if counts != [("events", 2)]:
            self.audit_mismatches.append(f"폐기 토큰 창의 나머지 행 {counts}, 예상 [('events', 2)]")
        for table, row, _ in revoked:
            if row["actor"] != self.revoked_token:
                self.attribution.append(f"폐기 토큰 창의 나머지 행: 주체 {row['actor'] or '없음'}, 예상 {self.revoked_token}")
        return {"flood": sorted(flood.elements()), "revoked": counts}

    def serving(self):
        """Wait until a new API process answers. Its summary run starts before its listeners are served, so an answer
        orders its start row before the next read."""
        self.expect(self.rest.call("GET", "/api/v1/bootstrap/status", socket_path=self.ready["socket"]), 200, "재기동한 API 응답")

    def interrupted(self):
        """Send the 401s the next SIGKILL interrupts (AUDR-003 정정) and return the revoked token's request ID: first one
        without an identity, whose one-minute window stays open, then the revoked token's, the first 401 of a new window
        in this process, which is written before the answer."""
        anonymous = self.rest.call("GET", f"/api/v1/organizations/{self.org}")
        revoked = self.rest.call("GET", self.app_path("rollback-mcp") + "/revisions", self.revoked_secret)
        for what, reply in (("신원 없는 요청", anonymous), ("폐기 토큰", revoked)):
            check(reply.status == 401 and reply.body.get("code") == "E-AUTH-001", f"SIGKILL 전 {what} 응답 HTTP {reply.status}")
        return revoked.request_id

    def restarted(self, label, killed=None):
        """Judge the run rows a new API process wrote at its start (D-061 정정, AUDR-003).

        After a clean stop the process writes its start row only. After a SIGKILL it first writes a loss marker that
        holds the killed run's start time and its own; killed is then the request ID interrupted() returned, whose first
        event row is in the organization's audit after the restart and names the token (B.13.3).
        """
        seen, previous = len(self.windowed), self.started
        runs = self.lifecycle(label, [RUN_LOST, RUN_STARTED] if killed else [RUN_STARTED])
        if not killed:
            return {"runs": [row["action"] for row, _ in runs]}
        wanted = {"previousStartedAt": previous, "startedAt": self.started}
        markers = [{name: fields.get(name) for name in wanted} for row, fields in runs if row["action"] == RUN_LOST]
        if markers != [wanted]:
            self.audit_mismatches.append(f"{label}: 유실 표지의 기동 시각 {markers}, 예상 {[wanted]}")
        first = [(table, row) for table, row in self.windowed[seen:] if row["requestId"] == killed]
        counts = [(table, json.loads(row["fields"]).get("count")) for table, row in first]
        if counts != [("events", 1)]:
            self.audit_mismatches.append(f"{label}: SIGKILL 직전 폐기 토큰 401의 첫 사건 행 {counts}, 예상 [('events', 1)]")
        for table, row in first:
            if row["actor"] != self.revoked_token:
                self.attribution.append(f"{label}: 첫 사건 행 주체 {row['actor'] or '없음'}, 예상 {self.revoked_token}")
        return {"runs": [row["action"] for row, _ in runs], "firstEvent": counts}

    def verdict(self):
        """Fail on the audit findings collected over the journey, after the processes stopped cleanly."""
        check(not self.audit_mismatches, f"감사 기록 불일치 {len(self.audit_mismatches)}건: " + "; ".join(self.audit_mismatches))
        check(not self.attribution, f"감사 행 주체 불일치 {len(self.attribution)}건(B.13.3): " + "; ".join(self.attribution))

    def audit_evidence(self):
        windowed = [{"table": table, "action": row["action"], "actor": row["actor"], "fields": json.loads(row["fields"])}
                    for table, row in self.windowed]
        return {"stages": self.report["audit"], "runs": self.report["runs"], "windowed": windowed,
                "humanCLI": self.report["humanCLI"], "mismatches": self.audit_mismatches, "attribution": self.attribution}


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

        def launch():
            process = subprocess.Popen([bin_dir / "codename-server", "--role", "api"], env=dict(api_env, **ready["env"]),
                                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            logs = Drain(process.stderr, api_started)
            if not (logs.event.wait(60) and process.poll() is None):
                stop(process, 95)
                (evidence / "e2e-25-api-start.log").write_bytes(logs.text())
                check(False, "API 프로세스가 시작 단계에 도달하지 못함")
            return process, logs

        def ended(code, logs, name, clean):
            text = logs.text()
            (evidence / name).write_bytes(text)
            if clean:
                check(code == 0 and b'"phase":"stopped"' in text, f"API 정상 종료 실패 (종료 코드 {code})")
            else:
                check(code == -signal.SIGKILL, f"API SIGKILL 종료 코드 {code}")
            run.scanner.clean(text, f"API 로그 {name}")

        try:
            fixture = Fixture(child)
            ready = fixture.ready()
            api, logs = launch()
            run = Journey(bin_dir, home, ready, fixture)
            try:
                report = run.run()
            finally:
                (evidence / "e2e-25-audit.json").write_text(json.dumps(run.audit_evidence(), ensure_ascii=False, indent=1))
            ended(stop(api, 95), logs, "e2e-25-api.log", True)
            api = None
            report["drained"] = run.drained()
            # AUDR-003 정정 (06 E2E-25): after a clean stop the next start leaves no loss marker. A SIGKILL right after a
            # 401 without an identity and the revoked token's 401 loses the open window but not the token's first event,
            # and the next start leaves a loss marker.
            api, logs = launch()
            run.serving()
            report["restarted"] = run.restarted("after-clean-stop")
            killed = run.interrupted()
            api.kill()
            ended(api.wait(timeout=60), logs, "e2e-25-api-killed.log", False)
            api, logs = launch()
            run.serving()
            report["killed"] = run.restarted("after-sigkill", killed)
            ended(stop(api, 95), logs, "e2e-25-api-restarted.log", True)
            api = None
            run.lifecycle("final-stop", [RUN_STOPPED])
            (evidence / "e2e-25-audit.json").write_text(json.dumps(run.audit_evidence(), ensure_ascii=False, indent=1))
            run.verdict()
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
