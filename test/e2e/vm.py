"""Time installation on the fresh VM supplied by the explicitly enabled lab driver."""

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import time
import uuid

from performance import nearest_rank
from process import check, output

PROFILES = ("standard", "evaluation")


def install_samples(driver, result):
    path = Path(driver)
    check(path.is_absolute() and path.is_file() and os.access(path, os.X_OK),
          "VM 설치 드라이버에는 실행 가능한 절대 경로가 필요")
    result["profile"] = "fresh-reference-vm"
    result["percentile"] = "nearest-rank"
    result["samples"] = {}
    for profile in PROFILES:
        samples = []
        result["samples"][profile] = {"raw": samples}
        for _ in range(10):
            sample = {"run_id": "cn-r6c-" + uuid.uuid4().hex}
            samples.append(sample)
            argv = [path, sample["run_id"], profile]
            try:
                prepared = json.loads(output([*argv, "prepare"], timeout=180).stdout)
                check(prepared.get("fresh_vm") is True, "새 VM을 확인하지 못함")
                sample["started_at"] = datetime.now(timezone.utc).isoformat()
                start = time.monotonic()
                verified = json.loads(output([*argv, "install-and-verify"], timeout=600).stdout)
                sample["seconds"] = time.monotonic() - start
                ports = verified.get("public_management_ports")
                check(verified.get("first_admin_session") is True and type(ports) is int and ports == 0,
                      "관리 세션 확인 또는 기본 비공개 검증 실패")
                sample["admin_session_verified"] = True
            finally:
                cleaned = json.loads(output([*argv, "cleanup"], timeout=180).stdout)
                check(cleaned.get("removed") is True, "격리 VM 정리를 확인하지 못함")
                sample["cleanup"] = "passed"
        p90 = nearest_rank([sample["seconds"] for sample in samples], 90)
        result["samples"][profile]["p90_s"] = p90
        check(p90 <= 300, f"설치 p90 초과 ({profile}, {p90:.3f}초)")
    return result
