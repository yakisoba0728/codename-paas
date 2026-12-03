"""Traffic observations for the local Traefik data plane."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timezone
from http.client import HTTPConnection, HTTPException
import json
import os
from pathlib import Path
import re
import threading
import time
import uuid

from process import Wire, check, output, process

HOST = "edge.e2e.example.test"
PERIOD = 0.05
STABLE_SAMPLES = 20
DOCKER = ["docker", "--host=unix:///var/run/docker.sock"]
RESPONDER = """#!/bin/sh
cr=$(printf '\\r')
while IFS= read -r line && [ "$line" != "$cr" ]; do :; done
exec cat /fixture/response
"""


def docker(*args):
    env = {key: value for key, value in os.environ.items() if key not in (
        "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH",
    )}
    return output([*DOCKER, *args], env=env, timeout=90).stdout.decode().strip()


def publish_response(directory, status, body):
    reply = f"HTTP/1.1 {status}\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n{body}"
    staged = directory / "next"
    staged.write_bytes(reply.encode())
    staged.replace(directory / "response")


def image_pins():
    pins = {}
    for line in Path("tools/versions.lock").read_text().splitlines():
        parts = line.split("|")
        if parts[0] == "image":
            name, tag, digest = parts[1:4]
            pins[name] = f"{tag}@{digest}"
    return pins


@contextmanager
def edge_lab(root):
    prefix = "cn-r6c-" + uuid.uuid4().hex[:16]
    label = "codename.example/test-run=" + prefix
    images = image_pins()
    dynamic = root / "dynamic"
    dynamic.mkdir(mode=0o755)
    try:
        docker("network", "create", "--label", label, prefix)
        backends = {}
        for name in ("blue", "green"):
            directory = root / name
            directory.mkdir(mode=0o755)
            responder = directory / "respond"
            responder.write_text(RESPONDER)
            responder.chmod(0o755)
            publish_response(directory, "200 OK", name)
            container = prefix + "-" + name
            docker("run", "-d", "--name", container, "--label", label, "--network", prefix,
                   "--publish", "127.0.0.1::8080",
                   "--mount", f"type=bind,src={directory},dst=/fixture,readonly",
                   images["busybox"], "nc", "-lk", "-p", "8080", "-e", "/fixture/respond")
            ip = docker("inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", container)
            backends[name] = (ip, local_port(container, 8080))
        proxy = prefix + "-edge"
        docker("run", "-d", "--name", proxy, "--label", label, "--network", prefix,
               "--publish", "127.0.0.1::8000", "--mount", f"type=bind,src={dynamic},dst=/dynamic,readonly",
               images["traefik"], "--entrypoints.web.address=:8000", "--providers.file.directory=/dynamic",
               "--providers.file.watch=true")
        yield local_port(proxy, 8000), backends, {"run": prefix, "traefik": images["traefik"], "busybox": images["busybox"]}
    finally:
        cleanup_docker(label)


def cleanup_docker(label):
    failures = []
    for kind, listing, remove in (
        ("컨테이너", ("ps", "-aq"), ("rm", "-fv")),
        ("네트워크", ("network", "ls", "-q"), ("network", "rm")),
        ("볼륨", ("volume", "ls", "-q"), ("volume", "rm")),
    ):
        try:
            args = (*listing, "--filter", f"label={label}")
            for identity in docker(*args).splitlines():
                docker(*remove, identity)
            check(not docker(*args), f"{kind} 잔류")
        except (OSError, RuntimeError) as error:
            failures.append(f"{kind}: {error}")
    check(not failures, f"{label} 정리 실패 {failures}")


def local_port(container, port):
    mapped = docker("port", container, f"{port}/tcp")
    check(re.fullmatch(r"127\.0\.0\.1:[0-9]+", mapped), "시험 포트가 loopback에 바인딩되지 않음")
    return int(mapped.rsplit(":", 1)[1])


def request(port, start, due=None):
    now = time.monotonic()
    sample = {"due_s": None if due is None else due - start, "started_s": now - start}
    connection = HTTPConnection("127.0.0.1", port, timeout=1)
    try:
        connection.request("GET", "/", headers={"Host": HOST})
        response = connection.getresponse()
        body = response.read(16)
        sample.update(status=response.status, revision=response.getheader("X-Codename-Route-Revision"),
                      backend=body.decode() if body in (b"blue", b"green") else None)
    except (OSError, HTTPException) as error:
        sample.update(error=type(error).__name__)
    finally:
        connection.close()
    sample["finished_s"] = time.monotonic() - start
    return sample


def nearest_rank(samples, p):
    if not samples:
        raise ValueError("백분위수 표본 누락")
    ordered = sorted(samples)
    return ordered[(len(ordered) * p + 99) // 100 - 1]


@contextmanager
def traffic(port, epoch, samples):
    done = threading.Event()
    with ThreadPoolExecutor(max_workers=24) as workers:
        pending = []

        def schedule():
            due = time.monotonic()
            while not done.wait(max(0, due - time.monotonic())):
                pending.append(workers.submit(request, port, epoch, due))
                due += PERIOD

        thread = threading.Thread(target=schedule)
        thread.start()
        try:
            yield
        finally:
            done.set()
            thread.join()
            samples.extend(job.result() for job in pending)


def apply(child, wire, generation, backends, epoch):
    started = time.monotonic() - epoch
    child.stdin.write(json.dumps({"Generation": generation, "Backends": backends}).encode() + b"\n")
    child.stdin.flush()
    result = json.loads(wire.line())
    result.update(command_generation=generation, requested_s=started, confirmed_s=time.monotonic() - epoch)
    return result


def require_route(result, generation):
    check(result["generation"] == generation and not result.get("error") and result["revision"],
          f"라우트 세대 {generation} 적용·관측 불일치")


def health_failure(root, port, backends, epoch, data):
    bad = root / "blue"
    beginning = time.monotonic()
    publish_response(bad, "500 Internal Server Error", "blue")
    data["injected_s"] = beginning - epoch
    data["first_origin_probe"] = request(backends["blue"][1], epoch)
    check(data["first_origin_probe"].get("status") == 500, "원본에서 500 상태가 관측되지 않음")
    due = time.monotonic()
    streak = []
    while time.monotonic() - beginning < 30:
        time.sleep(max(0, due - time.monotonic()))
        sample = request(port, epoch, due)
        due += PERIOD
        data["probes"].append(sample)
        if (sample.get("status") == 200 and sample.get("backend") == "green"
                and sample.get("revision") == data["expected_revision"]):
            streak.append(sample)
        else:
            data["last_unstable_s"] = sample["started_s"] - data["injected_s"]
            streak.clear()
        if len(streak) == STABLE_SAMPLES:
            elapsed = streak[0]["started_s"] - data["injected_s"]
            data.update(exclusion_upper_bound_s=elapsed, stable_s=elapsed,
                        stable_confirmed_s=streak[-1]["finished_s"] - data["injected_s"])
            check(elapsed <= 15 and data["stable_confirmed_s"] <= 30, "헬스 실패 제외 또는 안정 응답 제한 초과")
            return
    raise RuntimeError("정상 백엔드 연속 응답을 30초 안에 관측하지 못함")


def exercise(child, wire, root, port, backends, report):
    report["started_at"] = datetime.now(timezone.utc).isoformat()
    epoch = time.monotonic()
    routes, samples, health = report["routes"], report["requests"], report["health"]
    blue, green = (backends[name][0] for name in ("blue", "green"))
    routes.append(apply(child, wire, 1, [blue], epoch))
    require_route(routes[-1], 1)
    expected = {routes[-1]["revision"]: "blue"}
    with traffic(port, epoch, samples):
        time.sleep(0.35)
        for generation in range(2, 12):
            backend = "green" if generation % 2 == 0 else "blue"
            routes.append(apply(child, wire, generation, [backends[backend][0]], epoch))
            require_route(routes[-1], generation)
            expected[routes[-1]["revision"]] = backend
            time.sleep(0.30)
    wrong = [sample for sample in samples if sample.get("status") != 200
             or expected.get(sample.get("revision")) != sample.get("backend")
             or sample.get("backend") not in ("blue", "green")]
    report["summary"] = {
        "rollouts": len(routes) - 1, "requests": len(samples), "errors": len(wrong),
        "observed_rps": (len(samples) - 1) / (samples[-1]["started_s"] - samples[0]["started_s"]),
        "request_p95_s": nearest_rank([item["finished_s"] - item["started_s"] for item in samples], 95),
    }
    check(len(expected) == 11 and {sample.get("revision") for sample in samples} == set(expected),
          "모든 세대에서 외부 응답을 관측해야 함")
    check(not wrong and report["summary"]["observed_rps"] >= 19, "롤아웃 요청 오류 또는 부하 부족")

    # A rejected candidate must restore the last confirmed generation.
    publish_response(root / "green", "500 Internal Server Error", "green")
    rejected = apply(child, wire, 12, [green], epoch)
    report["rejected_candidate"] = rejected
    check(rejected.get("rejected") is True, "500 후보가 제한 시간 내 거부되지 않음")
    restored = request(port, epoch)
    report["restored_route"] = restored
    report["candidate_rejection_and_restore_s"] = restored["finished_s"] - rejected["requested_s"]
    check(restored.get("status") == 200 and restored.get("revision") == routes[-1]["revision"],
          "후보 실패 뒤 이전 라우트 복원 불일치")
    publish_response(root / "green", "200 OK", "green")
    routes.append(apply(child, wire, 13, [blue, green], epoch))
    require_route(routes[-1], 13)
    before = [request(port, epoch) for _ in range(8)]
    health["before"] = before
    health["expected_revision"] = routes[-1]["revision"]
    check({sample.get("backend") for sample in before if sample.get("status") == 200} == {"blue", "green"},
          "장애 주입 전 두 백엔드 분산을 관측하지 못함")
    health_failure(root, port, backends, epoch, health)


def run(bin_dir, scratch, env, report):
    report.update({"profile": "local-traefik-http", "target_rps": 20, "routes": [],
                   "requests": [], "health": {"probes": [], "stable_samples": STABLE_SAMPLES},
                   "host": {"logical_cpus": os.cpu_count(), "memory_bytes": os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")}})
    with edge_lab(scratch) as (port, backends, lab):
        report["lab"] = lab
        fixture = dict(env, CN_E2E_FIXTURE=str(scratch), CN_E2E_EDGE=f"127.0.0.1:{port}")
        with process([bin_dir / "e2e.test", "-test.run=^TestServeEdge$"], env=fixture) as child:
            wire = Wire(child.stdout)
            check(wire.line() == b"ready", "Traefik 조립기 준비 실패")
            exercise(child, wire, scratch, port, backends, report)
    report["cleanup"] = "passed"
