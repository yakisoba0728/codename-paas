"""Distinguish a completed all-rule report from gosec analysis failures."""

import json
from pathlib import Path
import sys


def check(path, status):
    report = json.loads(path.read_text())
    if report["Golang errors"]:
        raise ValueError("Go 패키지 분석 오류")
    stats = report["Stats"]
    if stats["files"] <= 0 or stats["lines"] <= 0:
        raise ValueError("검사한 Go 소스가 없음")
    issues = report["Issues"]
    if issues is None:
        issues = []
    if not isinstance(issues, list):
        raise ValueError("진단 목록 형식 오류")
    findings = sum(not issue.get("suppressions") for issue in issues)
    if stats["found"] != findings or status != int(findings > 0):
        raise ValueError("탐지 건수와 스캐너 종료 상태 불일치")
    print(f"gosec 전체 보고 · 파일 {stats['files']}개, 탐지 {findings}건, 억제 {len(issues) - findings}건")


if __name__ == "__main__":
    try:
        check(Path(sys.argv[1]), int(sys.argv[2]))
    except (OSError, KeyError, AttributeError, TypeError, ValueError) as error:
        sys.exit(f"gosec 전체 보고 검사 실패 · {error}")
