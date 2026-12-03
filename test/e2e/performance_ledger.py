"""Bind a profile's first assertion failure to an authenticated CI receipt."""

import hashlib
import json
import os
from pathlib import Path
import re

from process import check
from run import write


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def previous_receipt(profile, sha, verdicts):
    # Only the CI coordinator may establish that a candidate/profile has never run.
    expected = os.getenv("CN_PERF_PREVIOUS_SHA256", "")
    supplied = os.getenv("CN_PERF_PREVIOUS_RECEIPT")
    attempt = os.getenv("CN_PERF_ATTEMPT", "")
    check(re.fullmatch(r"[1-9][0-9]*", attempt), "성능 CI 실행 번호가 필요")
    attempt = int(attempt)
    if attempt == 1:
        check(expected == "first" and not supplied, "최초 성능 CI 실행 확인이 필요")
        return attempt, None
    check(supplied and re.fullmatch(r"[0-9a-f]{64}", expected), "이전 성능 CI 원장과 신뢰할 수 있는 digest가 필요")
    raw = Path(supplied).read_bytes()
    check(hashlib.sha256(raw).hexdigest() == expected, "이전 성능 CI 원장의 digest 불일치")
    state = json.loads(raw)
    check((state["version"], state["candidate_sha"], state["profile"], state["attempt"]) == (1, sha, profile, attempt - 1),
          "이전 성능 CI 원장의 버전·후보 SHA·프로필·실행 번호 불일치")
    first = state["first_failure"]
    if first is not None:
        assertions = first["failed_assertions"]
        check(isinstance(assertions, dict) and assertions and assertions.keys() <= verdicts.keys()
              and all(isinstance(reason, str) and reason for reason in assertions.values()),
              "성능 CI 원장의 최초 단언 실패가 유효하지 않음")
    return attempt, first


def preserve_first_failure(report, previous):
    historical = report.get("quarantine", {}).get("first_failure", {})
    if historical.get("candidate_sha") == report["candidate_sha"]:
        previous = {**historical, "failed_assertions": {
            qr: "recorded_dind_timeout" for qr, result in historical["qr"].items() if result == "failed"
        }}
    if previous is None and report["classification"] == "assertion":
        previous = {
            "run_id": report["run_id"], "started_at": report["started_at"],
            "attempt": report.get("attempt"),
            "failed_assertions": dict(report["failed_assertions"]),
        }
    if previous is None:
        return
    report["first_failure"] = previous
    if report["status"] in ("passed", "skipped"):
        report["investigation_attempt"] = {"status": report["status"], "qr": report["qr"].copy()}
        report.update(status="failed", classification="prior_assertion")
        report["qr"].update(dict.fromkeys(previous["failed_assertions"], "failed"))


def write_receipt(evidence, profile, attempt, report):
    write(evidence / "performance-receipt.json", {
        "version": 1, "candidate_sha": report["candidate_sha"], "profile": profile, "attempt": attempt,
        "report_sha256": digest(evidence / "performance.json"), "first_failure": report.get("first_failure"),
    })
