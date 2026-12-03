"""Traffic observations for the local Traefik data plane."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timezone
from http.client import HTTPConnection, HTTPSConnection, HTTPException
import json
import os
from pathlib import Path
import re
import ssl
import socket
import subprocess
import threading
import time
import uuid

from candidate import checkout, load_sample
from docker_cli import docker
from process import MeasurementFailure, Wire, assert_measurement, check, output, process
from revision_image import BUILD_ID, REPO, build, locked_images

HOST = "edge.e2e.example.test"
PERIOD = 0.05
STABLE_SAMPLES = 20


@contextmanager
def edge_lab(root, report):
    prefix = "cn-r6c-" + uuid.uuid4().hex[:16]
    label = "codename.example/test-run=" + prefix
    images = {name: f"{ref}@{digest}" for name, (ref, digest) in locked_images("image").items()}
    dynamic = root / "dynamic"
    dynamic.mkdir(mode=0o755)
    cert, key = root / "cert.pem", root / "key.pem"
    output(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-noenc", "-days", "1", "-subj", f"/CN={HOST}", "-addext", f"subjectAltName=DNS:{HOST}",
            "-keyout", key, "-out", cert])
    (dynamic / "tls.yml").write_text("tls:\n  certificates:\n    - certFile: /cert.pem\n      keyFile: /key.pem\n")
    archive, digest, _ = build(root)
    image = REPO + "@" + digest
    docker("load", "-i", str(archive))
    try:
        docker("network", "create", "--label", label, prefix)
        backends = {marker: start_backend(root, prefix, marker, digest) for marker in ("blue", "green")}
        proxy = prefix + "-edge"
        docker("run", "-d", "--name", proxy, "--label", label, "--network", prefix,
               "--publish", "127.0.0.1::8000", "--publish", "127.0.0.1::8080",
               "--mount", f"type=bind,src={dynamic},dst=/dynamic,readonly",
               "--mount", f"type=bind,src={cert},dst=/cert.pem,readonly",
               "--mount", f"type=bind,src={key},dst=/key.pem,readonly",
               images["traefik"], "--entrypoints.web.address=:8000", "--entrypoints.web.http.tls=true",
               "--api.insecure=true", "--providers.file.directory=/dynamic", "--providers.file.watch=true")
        yield local_port(proxy, 8000), local_port(proxy, 8080), ssl.create_default_context(cafile=cert), backends, {
            "run": prefix, "traefik": images["traefik"], "fixture": image, "builds": {BUILD_ID: digest},
        }
    except MeasurementFailure as failure:
        report.setdefault("failed_qr", {})[failure.qr] = str(failure)
        raise
    finally:
        cleanup_docker(label)


def start_backend(root, prefix, marker, digest):
    directory = root / marker
    directory.mkdir(mode=0o755, exist_ok=True)
    name = prefix + "-" + marker
    docker("run", "-d", "--name", name, "--hostname", name, "--label", "codename.example/test-run=" + prefix,
           "--network", prefix, "--publish", "127.0.0.1::8080", "-e", "FIXTURE_MARKER=" + marker,
           "--mount", f"type=bind,src={directory},dst=/fault,readonly", REPO + "@" + digest)
    backend = {"container": name, "port": local_port(name, 8080), "build": BUILD_ID,
               "marker": marker, "revision_id": "lab-" + marker, "digest": digest}
    observe_docker({marker: backend}, prefix)
    return backend


def await_ready(backend, epoch):
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        sample = request(backend["port"], epoch, path="/ready")
        if matches(sample, backend):
            return sample
        time.sleep(PERIOD)
    raise RuntimeError("후보 컨테이너 readiness 확인 실패")


def stop_backend(backend, epoch):
    docker("stop", "-t", "4", backend["container_id"])
    state = json.loads(docker("inspect", "--format", "{{json .State}}", backend["container_id"]))
    assert_measurement(not state["Running"] and state["ExitCode"] == 0, "QR-04", "드레인 뒤 정상 종료를 관측하지 못함")
    return {"observed_s": time.monotonic() - epoch, "docker_finished_at": state["FinishedAt"]}


def observe_docker(backends, network):
    observed = json.loads(docker("inspect", *(item["container"] for item in backends.values())))
    for item, live in zip(backends.values(), observed, strict=True):
        assert_measurement(live["State"]["Running"] and live["Name"] == "/" + item["container"]
              and live["Config"]["Image"] == REPO + "@" + item["digest"],
              "QR-04", "실제 Docker 컨테이너와 승인 배포 불일치")
        item["instance"] = live["Config"]["Hostname"]
        item["address"] = live["NetworkSettings"]["Networks"][network]["IPAddress"]
        item["container_id"] = live["Id"]


def matches(sample, backend):
    return sample.get("status") == 200 and all(
        sample.get(key) == backend[key] for key in ("build", "marker", "instance")
    )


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
        except (OSError, RuntimeError, subprocess.SubprocessError) as error:
            failures.append(f"{kind}: {error}")
    check(not failures, f"{label} 정리 실패 {failures}")


def local_port(container, port):
    mapped = docker("port", container, f"{port}/tcp")
    check(re.fullmatch(r"127\.0\.0\.1:[0-9]+", mapped), "시험 포트가 loopback에 바인딩되지 않음")
    return int(mapped.rsplit(":", 1)[1])


class EdgeHTTPS(HTTPSConnection):
    def __init__(self, host, port, *, timeout, context, server_name=HOST):
        super().__init__(host, port, timeout=timeout, context=context)
        self.tls = context
        self.server_name = server_name

    def connect(self):
        with_socket = socket.create_connection((self.host, self.port), self.timeout)
        try:
            self.sock = self.tls.wrap_socket(with_socket, server_hostname=self.server_name)
        except OSError:
            with_socket.close()
            raise


def request(port, start, due=None, *, tls=None, path="/", host=HOST):
    now = time.monotonic()
    sample = {"due_s": None if due is None else due - start, "started_s": now - start}
    connection = (EdgeHTTPS("127.0.0.1", port, timeout=1, context=tls, server_name=host) if tls
                  else HTTPConnection("127.0.0.1", port, timeout=1))
    try:
        connection.request("GET", path, headers={"Host": host})
        response = connection.getresponse()
        response.read()
        sample.update(status=response.status, route_revision=response.getheader("X-Codename-Route-Revision"),
                      build=response.getheader("X-Codename-Fixture-Build"),
                      marker=response.getheader("X-Codename-Fixture-Marker"),
                      instance=response.getheader("X-Codename-Fixture-Instance"))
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
def traffic(port, tls, epoch, samples, *, host=HOST):
    done = threading.Event()
    with ThreadPoolExecutor(max_workers=24) as workers:
        pending = []

        def schedule():
            due = time.monotonic()
            while not done.wait(max(0, due - time.monotonic())):
                pending.append(workers.submit(request, port, epoch, due, tls=tls, host=host))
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
    if result.get("publish_age_s") is not None:
        result["published_s"] = result["confirmed_s"] - result["publish_age_s"]
    return result


def require_route(result, generation, qr="QR-04"):
    assert_measurement(result["generation"] == generation and not result.get("error") and result["revision"], qr,
          f"라우트 세대 {generation} 적용·관측 불일치")


def route_servers(port):
    with_connection = HTTPConnection("127.0.0.1", port, timeout=1)
    try:
        with_connection.request("GET", "/api/http/services")
        response = with_connection.getresponse()
        check(response.status == 200, "Traefik 라우트 조회 실패")
        return {server["url"] for service in json.loads(response.read())
                if service["name"].endswith("@file") for server in service.get("loadBalancer", {}).get("servers", [])}
    finally:
        with_connection.close()


def stable_response(port, tls, epoch, start, backend, samples, limit=30, qr="QR-04"):
    due = time.monotonic()
    streak = []
    while due - epoch - start <= limit:
        time.sleep(max(0, due - time.monotonic()))
        sample = request(port, epoch, due, tls=tls)
        samples.append(sample)
        if matches(sample, backend):
            streak.append(sample)
            if len(streak) == STABLE_SAMPLES:
                return streak[0]["finished_s"] - start, streak[-1]["finished_s"] - start
        else:
            streak.clear()
        due = max(time.monotonic(), due + PERIOD)
    assert_measurement(False, qr, f"{limit}초 안에 정상 연속 응답을 관측하지 못함")


def health_failure(root, port, admin, tls, backends, epoch, data):
    blue, green = backends["blue"], backends["green"]
    before = data["before"] = []
    seen = set()
    deadline = time.monotonic() + 6
    while len(seen) < 2 and time.monotonic() < deadline:
        sample = request(port, epoch, tls=tls)
        before.append(sample)
        seen.update(marker for marker, backend in backends.items() if matches(sample, backend))
        if len(seen) < 2:
            time.sleep(PERIOD)
    data["before_servers"] = sorted(route_servers(admin))
    assert_measurement(len(seen) == 2, "QR-07", "장애 주입 전 두 백엔드 분산을 관측하지 못함")
    data["injected_s"] = time.monotonic() - epoch
    injected_wall = time.time_ns()
    (root / "blue" / "unhealthy").touch()
    data["first_origin_probe"] = request(blue["port"], epoch, path="/ready")
    assert_measurement(data["first_origin_probe"].get("status") == 500, "QR-07", "원본에서 500 상태가 관측되지 않음")
    start = data["injected_s"]
    due = time.monotonic()
    streak = []
    while time.monotonic() - epoch - start < 30:
        time.sleep(max(0, due - time.monotonic()))
        sample = request(port, epoch, due, tls=tls)
        data["probes"].append(sample)
        if "exclusion_observed_s" not in data and route_servers(admin) == {f'http://{green["address"]}:8080'}:
            data["exclusion_observed_s"] = time.monotonic() - epoch - start
        if matches(sample, green):
            streak.append(sample)
        else:
            streak.clear()
        if len(streak) >= STABLE_SAMPLES and "exclusion_observed_s" in data:
            events = [json.loads(line) for line in (root / "health.jsonl").read_text().splitlines() if line]
            observed = [event for event in events if event["host"] == blue["address"] and event["wall_ns"] >= injected_wall]
            assert_measurement(observed, "QR-07", "제품 헬스 프로브의 첫 실패 이벤트 누락")
            data["first_health_failure_s"] = (observed[0]["wall_ns"] - injected_wall) / 1_000_000_000
            data["stable_s"] = streak[0]["finished_s"] - start
            data["stable_confirmed_s"] = streak[-1]["finished_s"] - start
            assert_measurement(data["exclusion_observed_s"] <= 15 and data["stable_confirmed_s"] <= 30, "QR-07",
                  "헬스 실패 제외 또는 안정 응답 제한 초과")
            return
        due = max(time.monotonic(), due + PERIOD)
    assert_measurement(False, "QR-07", "정상 연속 응답과 백엔드 제외를 30초 안에 관측하지 못함")


def check_rollout(errors, actual_rps, route_count):
    assert_measurement(errors == 0 and actual_rps >= 19.8 and route_count == 11, "QR-04",
          "롤아웃 요청 오류 또는 20 RPS 부하 부족")


def unexpected_responses(samples, routes, backends):
    wrong = []
    route_index = 0
    for sample in samples:
        while route_index + 1 < len(routes) and sample["started_s"] >= routes[route_index + 1]["requested_s"]:
            route_index += 1
        result = routes[route_index]
        current = backends[result.get("marker", "blue")]
        previous = backends.get(result.get("previous"))
        if matches(sample, current):
            continue
        if previous and matches(sample, previous) and sample["finished_s"] <= result["drain"]["observed_s"]:
            result["last_previous_response_s"] = max(result.get("last_previous_response_s", 0), sample["finished_s"])
            continue
        wrong.append(sample)

    return wrong


def exercise(child, wire, root, port, admin, tls, backends, epoch, report):
    routes, samples, health = report["routes"], report["requests"], report["health"]
    blue, green = (backends[name]["address"] for name in ("blue", "green"))
    routes.append(apply(child, wire, 1, [blue], epoch))
    require_route(routes[-1], 1)
    first = request(port, epoch, tls=tls)
    report["first_lab_https"] = first
    assert_measurement(matches(first, backends["blue"]), "QR-04", "첫 HTTPS에서 승인 배포를 확인하지 못함")

    old = backends["blue"]
    lab = report["lab"]
    active = old
    with traffic(port, tls, epoch, samples):
        for generation in range(2, 12):
            previous = active
            active = start_backend(root, lab["run"], f"rollout-{generation}", previous["digest"])
            backends[active["marker"]] = active
            ready = await_ready(active, epoch)
            result = apply(child, wire, generation, [active["address"]], epoch)
            require_route(result, generation)
            result.update(marker=active["marker"], previous=previous["marker"], readiness=ready, probes=[])
            routes.append(result)
            stable_response(port, tls, epoch, result["requested_s"], active, result["probes"], limit=15)
            result["drain"] = stop_backend(previous, epoch)
        stable_response(port, tls, epoch, time.monotonic() - epoch, active, [], limit=15)

    wrong = unexpected_responses(samples, routes, backends)

    for result in routes[1:]:
        result["convergence_s"] = max(0, result.get("last_previous_response_s", result["published_s"]) - result["published_s"])
    actual = (len(samples) - 1) / (samples[-1]["started_s"] - samples[0]["started_s"])
    report["summary"] = {
        "rollouts": len(routes) - 1, "requests": len(samples), "errors": len(wrong), "observed_rps": actual,
        "request_p95_s": nearest_rank([item["finished_s"] - item["started_s"] for item in samples], 95),
        "scope": "docker-readiness-traefik-transition-graceful-stop",
    }
    report["unexpected_responses"] = wrong
    check_rollout(len(wrong), actual, len(routes))

    docker("start", old["container_id"])
    old["port"] = local_port(old["container_id"], 8080)
    observe_docker({"blue": old}, lab["run"])
    await_ready(old, epoch)
    blue = old["address"]
    routes.append(apply(child, wire, 12, [blue], epoch))
    require_route(routes[-1], 12)
    stop_backend(active, epoch)

    (root / "green" / "unhealthy").touch()
    rejected = apply(child, wire, 13, [green], epoch)
    report["rejected_candidate"] = rejected
    assert_measurement(rejected.get("rejected") is True and matches(request(port, epoch, tls=tls), backends["blue"]), "QR-05",
          "비정상 후보 거부 후 이전 라우트 복원 실패")
    (root / "green" / "unhealthy").unlink()

    rollbacks = report["route_restore_samples"]
    for generation in range(14, 34, 2):
        current = apply(child, wire, generation, [green], epoch)
        require_route(current, generation, "QR-05")
        assert_measurement(matches(request(port, epoch, tls=tls), backends["green"]), "QR-05", "롤백 직전 목표 응답 불일치")
        result = apply(child, wire, generation + 1, [blue], epoch)
        require_route(result, generation + 1, "QR-05")
        result["probes"] = []
        rollbacks.append(result)
        result["stable_s"], result["stable_confirmed_s"] = stable_response(
            port, tls, epoch, result["requested_s"], backends["blue"], result["probes"], limit=60, qr="QR-05",
        )

    report["route_restore_p95_s"] = nearest_rank([item["stable_s"] for item in rollbacks], 95)
    assert_measurement(report["route_restore_p95_s"] <= 60, "QR-05", "라우트 복귀 구성요소 p95 60초 초과")
    routes.append(apply(child, wire, 34, [blue, green], epoch))
    require_route(routes[-1], 34, "QR-07")
    health_failure(root, port, admin, tls, backends, epoch, health)


def run(bin_dir, scratch, env, report):
    sha, dirty = checkout()
    report.update(candidate_sha=sha, dirty=dirty, status="failed")
    check(not dirty, "변경된 작업 트리는 에지 성능 증거에서 제외")
    check(load_sample()["load"][0] <= 48, "에지 측정 시작 시 1분 부하 48 초과")
    epoch = time.monotonic()
    report.update({"profile": "local-traefik-https", "started_at": datetime.now(timezone.utc).isoformat(),
                   "target_rps": 20, "routes": [], "requests": [], "route_restore_samples": [],
                   "percentile": "nearest-rank",
                   "health": {"probes": [], "stable_samples": STABLE_SAMPLES, "probe_interval_s": PERIOD},
                   "host": {"logical_cpus": os.cpu_count(), "memory_bytes": os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")}})
    with edge_lab(scratch, report) as (port, admin, tls, backends, lab):
        report.update(lab=lab, deployments=backends)
        fixture = dict(env, CN_E2E_FIXTURE=str(scratch), CN_E2E_EDGE=f"127.0.0.1:{port}",
                       CN_E2E_EDGE_ADMIN=f"127.0.0.1:{admin}")
        with process([bin_dir / "e2e.test", "-test.run=^TestServeEdge$"], env=fixture) as child:
            wire = Wire(child.stdout)
            check(wire.line() == b"ready", "Traefik 조립기 준비 실패")
            exercise(child, wire, scratch, port, admin, tls, backends, epoch, report)
        observe_docker({name: backends[name] for name in ("blue", "green")}, lab["run"])
    report["cleanup"] = "passed"
    check(checkout() == (sha, False), "에지 측정 중 후보 SHA 또는 작업 트리 변경")
    check(load_sample()["load"][0] <= 48, "에지 측정 종료 시 1분 부하 48 초과")
    report["status"] = "passed"
