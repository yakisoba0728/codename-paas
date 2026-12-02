"""Exercise the three real binaries and both shutdown signals."""

import json
import os
import selectors
import signal
import subprocess
from pathlib import Path


BIN = Path("bin")
CANARY = "fixture-argument-must-not-appear"


def check(command, code, text):
    result = subprocess.run(command, capture_output=True, text=True, timeout=5, check=False)
    output = result.stdout + result.stderr
    if result.returncode != code or text not in output or CANARY in output:
        raise SystemExit(f"{Path(command[0]).name}: 종료 코드 또는 출력이 예상과 다릅니다 ({result.returncode})")


def wait_for_shutdown(command, component, shutdown):
    with subprocess.Popen(command, stderr=subprocess.PIPE, text=True) as process, selectors.DefaultSelector() as ready:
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


def main():
    server, agent, cli = (BIN / name for name in ("codename-server", "codename-agent", "codename"))
    for binary in (server, agent, cli):
        check([binary, "--help"], 0, f"usage: {binary.name}")
        check([binary, CANARY], 2, f"usage: {binary.name}")

    for role in ("api", "gateway", "worker", "signer"):
        command = [server, "--role", role]
        if os.getuid() == 0 or os.geteuid() == 0:
            check(command, 2, "control plane requires a non-root user")
        else:
            wait_for_shutdown(command, role, signal.SIGTERM)
    wait_for_shutdown([agent, "--gateway", "https://gateway.example:7443"], "agent", signal.SIGINT)


if __name__ == "__main__":
    main()
