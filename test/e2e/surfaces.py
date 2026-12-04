"""Exercise the real CLI and MCP against the same strict REST listener."""

import http.client
import json
import os
import secrets
import signal
import ssl
import uuid

from process import Wire, check, output, process


def get(address, ca, path, token=""):
    host, _, port = address.partition(":")
    connection = http.client.HTTPSConnection(host, int(port), timeout=5, context=ssl.create_default_context(cafile=ca))
    try:
        headers = {"Authorization": "Bearer " + token} if token else {}
        connection.request("GET", path, headers=headers)
        response = connection.getresponse()
        data = response.read((1 << 20) + 1)
        check(len(data) <= 1 << 20 and (not token or token.encode() not in data), "REST 응답 상한 또는 자격 노출")
        return response.status, json.loads(data)
    finally:
        connection.close()


class MCP:
    def __init__(self, child, canary):
        self.child = child
        self.wire = Wire(child.stdout)
        self.canary = canary.encode()
        self.seq = 0

    def call(self, method, **params):
        self.seq += 1
        prefix = "io.modelcontextprotocol/"
        params["_meta"] = {
            prefix + "protocolVersion": "2026-07-28",
            prefix + "clientInfo": {"name": "e2e", "version": "1"},
            prefix + "clientCapabilities": {},
        }
        frame = {"jsonrpc": "2.0", "id": self.seq, "method": method, "params": params}
        self.child.stdin.write(json.dumps(frame).encode() + b"\n")
        self.child.stdin.flush()
        line = self.wire.line()
        check(self.canary not in line, "MCP 응답에 합성 자격 노출")
        reply = json.loads(line)
        check(reply.get("id") == self.seq and reply.get("jsonrpc") == "2.0" and "result" in reply,
              "MCP JSON-RPC 응답 계약 불일치")
        return reply["result"]


def compare(bin_dir, scratch, env):
    human = "cdn_session_" + secrets.token_urlsafe(32)
    ai = "cdn_ai_" + secrets.token_urlsafe(32)
    home = scratch / "config"
    home.mkdir(mode=0o700)
    fixture = dict(env, CN_E2E_FIXTURE=str(scratch), CN_E2E_HUMAN_TOKEN=human, CN_E2E_AI_TOKEN=ai)
    with process([bin_dir / "e2e.test", "-test.run=^TestServeManagement$"], env=fixture,
                 graceful=signal.SIGTERM) as server:
        address = Wire(server.stdout).line().decode()
        ca = scratch / "ca.pem"
        base = {"XDG_CONFIG_HOME": str(home), "CODENAME_SERVER": "https://" + address, "CODENAME_CA_FILE": str(ca)}
        cli = bin_dir / "codename"
        code, rest = get(address, ca, "/api/v1/access", human)
        result = output([cli, "status", "-o", "json"], env=dict(base, CODENAME_TOKEN=human), canaries=(human,))
        check(code == 200 and json.loads(result.stdout) == rest and rest["publicExposure"] is False
              and rest["listenAddresses"] == ["127.0.0.1"], "CLI·REST 관리 상태 불일치")
        code, denied = get(address, ca, "/api/v1/organizations", ai)
        check(code == 404 and denied["code"] == "E-RES-001", "미개방 REST 경로에 대한 거부 불일치")
        ai_env = dict(base, CODENAME_TOKEN=ai)
        result = output([cli, "org", "list", "-o", "json"], env=ai_env, expected=4, canaries=(ai,))
        cli_problem = json.loads(result.stdout)
        with process([cli, "mcp", "serve", "--toolsets=read"], env=ai_env) as child:
            mcp = MCP(child, ai)
            server_info = mcp.call("server/discover")
            check(server_info["_meta"]["io.modelcontextprotocol/serverInfo"]["name"] == "codename",
                  "MCP 서버 식별자 불일치")
            tool = mcp.call("tools/call", name="org_list", arguments={})
            check(tool.get("isError") is True, "MCP 조직 목록 거부 누락")
        mcp_problem = tool["structuredContent"]
        problems = [denied, cli_problem, mcp_problem]
        check(all(p["code"] == denied["code"] and p["status"] == code for p in problems), "세 표면 오류 불일치")
        ids = [str(uuid.UUID(p["requestId"])) for p in problems]
        check(len(set(ids)) == len(ids), "요청 추적 ID 재사용")
    check(not os.path.lexists(scratch / "setup.sock"), "관리 Unix 소켓 잔류")
    return {"status": 200, "org_list": {"status": code, "code": denied["code"], "request_ids": ids}}
