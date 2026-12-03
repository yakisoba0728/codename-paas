"""Check startup validation and signal handling without worker, gateway, signer or agent product configuration."""

import json
import os
import selectors
import signal
import socket
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory


BIN = Path("bin")
CANARY = "fixture-argument-must-not-appear"


def check(command, code, text):
    result = subprocess.run(command, capture_output=True, text=True, timeout=5, check=False)
    output = result.stdout + result.stderr
    if result.returncode != code or text not in output or CANARY in output:
        raise SystemExit(f"{Path(command[0]).name}: 종료 코드 또는 출력이 예상과 다릅니다 ({result.returncode})")


def check_signal_handling_without_product_config(command, component, shutdown):
    with subprocess.Popen(command, env={"CODENAME_BOOT_SMOKE": "1"}, stderr=subprocess.PIPE,
                          text=True) as process, selectors.DefaultSelector() as ready:
        try:
            ready.register(process.stderr, selectors.EVENT_READ)
            if not ready.select(timeout=5):
                raise SystemExit(f"{component}: 부팅 시간 초과")
            started = json.loads(process.stderr.readline())
            if started.get("phase") != "started" or started.get("component") != component:
                raise SystemExit(f"{component}: 부팅 기록 불일치")
            process.send_signal(shutdown)
            _, output = process.communicate(timeout=5)
            stopped = json.loads(output)
            if process.returncode != 0 or stopped.get("phase") != "stopped" or stopped.get("component") != component:
                raise SystemExit(f"{component}: 종료 기록 불일치")
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)


def check_mcp(cli):
    version = "2026-07-28"
    canary = "cdn_ai_fixture-stdio-canary"
    protocol = "io.modelcontextprotocol/"
    client = {"name": "boot-smoke", "version": "1"}
    with TemporaryDirectory(prefix="cn-r6d-stdio-") as config:
        env = {"XDG_CONFIG_HOME": config, "CODENAME_SERVER": "https://127.0.0.1:1", "CODENAME_TOKEN": canary}
        command = [cli.resolve(), "mcp", "serve"]
        with subprocess.Popen(command, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True) as process, selectors.DefaultSelector() as ready:
            ready.register(process.stdout, selectors.EVENT_READ)

            def call(request_id, method, params):
                frame = {"jsonrpc": "2.0", "id": request_id, "method": method, "params": params}
                process.stdin.write(json.dumps(frame) + "\n")
                process.stdin.flush()
                if not ready.select(timeout=5):
                    raise SystemExit("MCP stdio 응답 시간 초과")
                line = process.stdout.readline()
                response = json.loads(line)
                if response.get("id") != request_id or response.get("jsonrpc") != "2.0" or canary in line:
                    raise SystemExit("MCP stdio 응답 계약 불일치")
                return response

            try:
                legacy = call(1, "initialize", {"protocolVersion": version, "clientInfo": client, "capabilities": {}})
                if legacy.get("error", {}).get("code") != -32022:
                    raise SystemExit("MCP 레거시 초기화 거부 불일치")
                meta = {protocol + "protocolVersion": version, protocol + "clientInfo": client,
                        protocol + "clientCapabilities": {}}
                discovery = call(2, "server/discover", {"_meta": meta}).get("result", {})
                server = discovery.get("_meta", {}).get(protocol + "serverInfo", {})
                if server.get("name") != "codename" or discovery.get("supportedVersions") != [version]:
                    raise SystemExit("MCP 서버 또는 지원 버전 불일치")
                listed = call(3, "tools/list", {"_meta": meta}).get("result", {}).get("tools", [])
                if not any(tool.get("name") == "org_list" for tool in listed):
                    raise SystemExit("임베드된 OpenAPI의 MCP 도구 누락")
                process.stdin.close()
                process.stdin = None
                stdout, stderr = process.communicate(timeout=5)
                if process.returncode != 0 or stdout or stderr:
                    raise SystemExit("MCP stdio 종료 또는 진단 출력 불일치")
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=5)


def api_requires_configuration(command):
    with TemporaryDirectory() as directory, socket.socket() as port:
        port.bind(("127.0.0.1", 0))
        address = port.getsockname()
        port.close()
        bootstrap = Path(directory) / "bootstrap.sock"
        dsn = Path(directory) / "dsn"
        dsn.write_text(CANARY)
        dsn.chmod(0o600)
        env = {key: value for key, value in os.environ.items() if not key.startswith("CODENAME_")}
        env.update(
            CODENAME_DATABASE_DSN_FILE=str(dsn),
            CODENAME_BOOTSTRAP_SOCKET=str(bootstrap),
            CODENAME_MANAGEMENT_ADDRESS=f"{address[0]}:{address[1]}",
        )
        result = subprocess.run(command, env=env, capture_output=True, text=True, timeout=5, check=False)
        expected = "api configuration is missing or invalid"
        if result.returncode != 2 or result.stdout or result.stderr.strip() != expected or bootstrap.exists():
            raise SystemExit("api: 설정 누락 거부 또는 출력이 예상과 다릅니다.")
        with socket.socket() as listener:
            listener.bind(address)


def main():
    server, agent, cli = (BIN / name for name in ("codename-server", "codename-agent", "codename"))
    for binary in (server, agent, cli):
        check([binary, "--help"], 0, f"usage: {binary.name}")
        check([binary, CANARY], 2, f"usage: {binary.name}")

    check_mcp(cli)

    for role in ("api", "gateway", "worker", "signer"):
        command = [server, "--role", role]
        if os.getuid() == 0 or os.geteuid() == 0:
            check(command, 2, "control plane requires a non-root user")
        elif role == "api":
            api_requires_configuration(command)
        elif role == "worker":
            # Missing key files do not stop the worker, so without configuration it stops at its role configuration.
            check(command, 2, "control plane role configuration is incomplete")
        else:
            check_signal_handling_without_product_config(command, role, signal.SIGTERM)
    check_signal_handling_without_product_config([agent, "--gateway", "https://gateway.example:7443"], "agent", signal.SIGINT)


if __name__ == "__main__":
    main()
