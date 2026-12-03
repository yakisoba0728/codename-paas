"""Observe installation, first deployment, and outages in a disposable VM lab."""

from datetime import datetime, timezone
import http.client
import json
import os
from pathlib import Path
import ssl
import time
from urllib.parse import urlsplit
import uuid

from performance import nearest_rank
from process import check, output
from revision_image import image_pins
from runtime_observation import observe

PROFILES = ("standard", "evaluation")
METADATA = ("os_image_digest", "vcpus", "memory_mib", "network", "image_cache", "dns_preparation")


def driver_path(driver):
    path = Path(driver)
    check(path.is_absolute() and path.is_file() and os.access(path, os.X_OK),
          "VM 드라이버에는 실행 가능한 절대 경로가 필요")
    return path


def call(argv, action, timeout=180):
    return json.loads(output([*argv, action], timeout=timeout).stdout)


def prepare(argv, sample):
    metadata = call(argv, "prepare")
    check(metadata.get("fresh_vm") is True and all(metadata.get(key) for key in METADATA),
          "새 참조 VM 또는 측정 조건을 확인하지 못함")
    sample["environment"] = {key: metadata[key] for key in METADATA}


def cleanup(argv, sample):
    check(call(argv, "cleanup").get("removed") is True, "격리 VM 정리를 확인하지 못함")
    sample["cleanup"] = "passed"


def lab_samples(driver, result, measure, limit):
    path = driver_path(driver)
    result.update(profile="fresh-reference-vm", percentile="nearest-rank", samples={}, limit_s=limit)
    failures = []
    for profile in PROFILES:
        rows = []
        result["samples"][profile] = {"raw": rows}
        for _ in range(10):
            sample = {"run_id": "cn-r6c-" + uuid.uuid4().hex}
            rows.append(sample)
            argv = [path, sample["run_id"], profile]
            try:
                prepare(argv, sample)
                sample["started_at"] = datetime.now(timezone.utc).isoformat()
                sample["seconds"] = measure(argv, sample)
            finally:
                cleanup(argv, sample)
        durations = [sample["seconds"] for sample in rows]
        result["samples"][profile]["p90_s"] = nearest_rank(durations, 90)
        if result["samples"][profile]["p90_s"] > limit:
            failures.append(profile)
    check(not failures, f"p90 {limit}초 초과 {failures}")
    return result


def install_samples(driver, result):
    def install(argv, sample):
        start = time.monotonic()
        verified = call(argv, "install-and-verify", timeout=600)
        elapsed = time.monotonic() - start
        ports = verified.get("public_management_ports")
        check(verified.get("first_admin_session") is True and type(ports) is int and ports == 0,
              "관리 세션 확인 또는 기본 비공개 검증 실패")
        sample["admin_session_verified"] = True
        return elapsed

    return lab_samples(driver, result, install, 300)


class HTTPSProbe:
    def __init__(self, info):
        self.url = urlsplit(info["url"])
        check(self.url.scheme == "https" and self.url.hostname and self.url.username is None and self.url.password is None,
              "HTTPS 관측 대상이 유효하지 않음")
        self.tls = ssl.create_default_context(cafile=info.get("ca_file"))

    def request(self):
        connection = http.client.HTTPSConnection(self.url.hostname, self.url.port, timeout=1, context=self.tls)
        try:
            connection.request("GET", self.url.path or "/")
            response = connection.getresponse()
            response.read(4096)
            return {
                "status": response.status, "build": response.getheader("X-Codename-Fixture-Build"),
                "marker": response.getheader("X-Codename-Fixture-Marker"),
                "instance": response.getheader("X-Codename-Fixture-Instance"),
            }
        except (OSError, http.client.HTTPException) as error:
            return {"error": type(error).__name__}
        finally:
            connection.close()


def approved(probe, deployment, instances):
    if probe.get("status") != 200:
        return False
    if deployment.get("fixture") is False:
        return deployment.get("active_revision") == deployment["revision_id"]
    return (
        probe.get("build") == deployment.get("build")
        and image_pins().get(probe.get("build")) == deployment.get("digest")
        and probe.get("marker") == deployment.get("marker")
        and isinstance(probe.get("instance"), str)
        and probe["instance"] in instances
    )


def first_deploy_samples(driver, result):
    def deploy(argv, sample):
        start = time.monotonic()
        deployment = call(argv, "guide-and-deploy", timeout=900)
        check(deployment.get("fixture") is True or (argv[-1] == "evaluation" and deployment.get("fixture") is False),
              "첫 배포 대상의 참조 픽스처 또는 사용자 평가 여부 누락")
        observer = HTTPSProbe(deployment)
        probes = sample["probes"] = []
        while time.monotonic() - start < 900:
            first = observer.request()
            elapsed = time.monotonic() - start
            probes.append(dict(first, seconds=elapsed))
            if first.get("status") == 200:
                instances = observe(deployment) if deployment["fixture"] else set()
                check(approved(first, deployment, instances), "첫 외부 HTTPS가 승인 배포와 불일치")
                sample["deployment"] = {key: deployment[key] for key in ("fixture", "revision_id")}
                sample["runtime_instances"] = sorted(instances)
                return elapsed
            time.sleep(0.5)
        raise RuntimeError("15분 안에 목표 리비전의 외부 HTTPS 성공을 관측하지 못함")

    return lab_samples(driver, result, deploy, 900)


def cp_outage(driver, result):
    argv = [driver_path(driver), "cn-r6c-" + uuid.uuid4().hex, "standard"]
    try:
        prepare(argv, result)
        deployment = call(argv, "prepare-outage")
        observer = HTTPSProbe(deployment)
        instances = observe(deployment)
        check(deployment.get("fixture") is True and approved(observer.request(), deployment, instances),
              "장애 전 참조 앱의 외부 HTTPS 실패")
        down = call(argv, "stop-cp")
        check(down.get("management_unavailable") is True and down.get("new_writes_unavailable") is True,
              "관리 연결과 신규 쓰기의 중단을 확인하지 못함")
        start = time.monotonic()
        samples = result["requests"] = []
        for second in range(1801):
            time.sleep(max(0, start + second - time.monotonic()))
            sample = observer.request()
            sample["elapsed_s"] = time.monotonic() - start
            samples.append(sample)
        verified = call(argv, "verify-cp-stopped")
        check(verified.get("management_unavailable") is True and verified.get("new_writes_unavailable") is True,
              "30분 장애가 유지되지 않음")
        check(observe(deployment) == instances, "CP 장애 시험 중 앱 인스턴스 변경")
        failures = sum(not approved(sample, deployment, instances) for sample in samples)
        result.update(duration_s=samples[-1]["elapsed_s"], availability=1 - failures / len(samples), errors=failures, limit=0.999)
        check(result["duration_s"] >= 1800 and result["availability"] >= 0.999, "CP 장애 중 가용성 기준 미달")
    finally:
        cleanup(argv, result)
