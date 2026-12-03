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
from process import assert_measurement, check, output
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


def lab_samples(driver, result, measure, limit, *, qr=None):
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
    if qr:
        assert_measurement(not failures, qr, f"p90 {limit}초 초과 {failures}")
    else:
        check(not failures, f"p90 {limit}초 초과 {failures}")
    return result


def install_samples(driver, result):
    def install(argv, sample):
        start = time.monotonic()
        verified = call(argv, "install-and-verify", timeout=600)
        session = verified["session_probe"]
        response = HTTPSProbe(session).request(token=session["token"])
        elapsed = time.monotonic() - start
        check(response.get("status") == 200, "독립 관리 세션 확인 실패")
        public = [HTTPSProbe(probe).request() for probe in verified["public_management_probes"]]
        check(public and all(item.get("error") in ("ConnectionRefusedError", "TimeoutError") for item in public),
              "외부 관측기에서 공개 관리 경로 차단 확인 실패")
        sample["public_management_probe_count"] = len(public)
        sample["admin_session_verified"] = True
        return elapsed

    return lab_samples(driver, result, install, 300, qr="QR-10")


class HTTPSProbe:
    def __init__(self, info):
        self.url = urlsplit(info["url"])
        check(self.url.scheme == "https" and self.url.hostname and self.url.username is None and self.url.password is None,
              "HTTPS 관측 대상이 유효하지 않음")
        self.tls = ssl.create_default_context(cafile=info.get("ca_file"))

    def request(self, *, method="GET", payload=None, token=None):
        connection = http.client.HTTPSConnection(self.url.hostname, self.url.port, timeout=1, context=self.tls)
        try:
            headers = {"Authorization": "Bearer " + token} if token else {}
            if payload is not None:
                headers["Content-Type"] = "application/json"
            connection.request(method, self.url.path or "/", json.dumps(payload) if payload is not None else None, headers)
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
        management = deployment["management_probe"]
        write = deployment["write_probe"]
        admin = HTTPSProbe(management)
        writer = HTTPSProbe(write)
        check(admin.request(token=management["token"]).get("status") == 200, "장애 전 관리 세션 확인 실패")
        call(argv, "stop-cp")

        def observe_down():
            responses = [admin.request(token=management["token"]),
                         writer.request(method="POST", payload=write["body"], token=write["token"])]
            check(all(item.get("status") in (502, 503, 504) or
                      item.get("error") in ("ConnectionRefusedError", "TimeoutError", "RemoteDisconnected")
                      for item in responses), "관리 연결과 신규 쓰기의 중단 확인 실패")

        observe_down()
        start = time.monotonic()
        samples = result["requests"] = []
        for second in range(1801):
            time.sleep(max(0, start + second - time.monotonic()))
            sample = observer.request()
            sample["elapsed_s"] = time.monotonic() - start
            samples.append(sample)
        observe_down()
        check(observe(deployment) == instances, "CP 장애 시험 중 앱 인스턴스 변경")
        failures = sum(not approved(sample, deployment, instances) for sample in samples)
        result.update(duration_s=samples[-1]["elapsed_s"], availability=1 - failures / len(samples), errors=failures, limit=0.999)
        assert_measurement(result["duration_s"] >= 1800 and result["availability"] >= 0.999, "QR-06", "CP 장애 중 가용성 기준 미달")
        call(argv, "restore-cp")
        check(admin.request(token=management["token"]).get("status") == 200 and
              approved(observer.request(), deployment, instances), "CP 복구 또는 기존 앱 HTTPS 확인 실패")
        result["restored"] = True
    finally:
        cleanup(argv, result)
