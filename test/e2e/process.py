"""Bounded subprocesses and stdio frames for the local E2E fixtures."""

from contextlib import contextmanager
import json
import os
from pathlib import Path
import selectors
import signal
import subprocess
import time


class MeasurementFailure(RuntimeError):
    def __init__(self, qr, message):
        super().__init__(message)
        self.qr = qr


def assert_measurement(condition, qr, message):
    if not condition:
        raise MeasurementFailure(qr, message)


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def output(argv, *, env=None, timeout=10, expected=0, canaries=()):
    result = subprocess.run(argv, env=env, capture_output=True, timeout=timeout, check=False)
    check(all(secret.encode() not in result.stdout + result.stderr for secret in canaries),
          "프로세스 출력에 합성 자격 노출")
    check(result.returncode == expected, f"{Path(argv[0]).name}: 종료 코드 {result.returncode}, 예상 {expected}")
    return result


class Wire:
    def __init__(self, stream):
        self.stream = stream
        self.buffer = bytearray()

    def line(self, timeout=10):
        deadline = time.monotonic() + timeout
        with selectors.DefaultSelector() as ready:
            ready.register(self.stream, selectors.EVENT_READ)
            while b"\n" not in self.buffer:
                if not ready.select(max(0, deadline - time.monotonic())):
                    raise TimeoutError("프로세스 응답 시간 초과")
                chunk = os.read(self.stream.fileno(), 4096)
                check(chunk and len(self.buffer) + len(chunk) <= 1 << 20, "stdio EOF 또는 프레임 상한 초과")
                self.buffer.extend(chunk)
        line, _, rest = self.buffer.partition(b"\n")
        self.buffer = rest
        return bytes(line)


@contextmanager
def process(argv, *, env, graceful="stdin"):
    with subprocess.Popen(argv, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as child:
        try:
            yield child
            if graceful == "stdin":
                child.stdin.close()
                child.stdin = None
            elif child.poll() is None:
                child.send_signal(graceful)
            child.communicate(timeout=95 if graceful != "stdin" else 10)
            check(child.returncode == 0, f"{Path(argv[0]).name}: 종료 코드 {child.returncode}")
        finally:
            if child.poll() is None:
                child.send_signal(signal.SIGTERM)
                try:
                    child.communicate(timeout=95 if graceful != "stdin" else 5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.communicate()


def lifecycle(binary, args, component, env, stop=signal.SIGTERM):
    before = time.monotonic()
    with process([binary, *args], env=env, graceful=stop) as child:
        wire = Wire(child.stderr)
        started = json.loads(wire.line())
        elapsed = time.monotonic() - before
        check(started.get("phase") == "started" and started.get("component") == component, "부팅 로그 불일치")
        child.send_signal(stop)
        stopped = json.loads(wire.line())
        check(stopped.get("phase") == "stopped" and stopped.get("component") == component, "종료 로그 불일치")
        check(child.wait(timeout=5) == 0, "정상 종료 실패")
    return elapsed
