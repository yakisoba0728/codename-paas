"""Join the Critical advisory inventory with explicitly registered case evidence."""

import argparse
import csv
from datetime import datetime
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

DIRECTORY = Path(__file__).resolve().parent
REPO = DIRECTORY.parents[2]
INVENTORY_SHA = "36ed680320d0fc1916f703340f3af52378b72d8f6c2d9da396bdf8da56f4694f"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def git(*args):
    return subprocess.check_output(["git", "-C", REPO, *args], text=True).strip()


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def fingerprint(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read_inventory():
    inventory = DIRECTORY / "advisories.tsv"
    require(fingerprint(inventory) == INVENTORY_SHA, "Critical 권고 인벤토리 SHA-256 불일치")
    with inventory.open(encoding="utf-8", newline="") as source:
        rows = list(csv.DictReader(source, delimiter="\t"))
    require(len(rows) == 96 and len({row["advisory_id"] for row in rows}) == 96
            and all(all(row.values()) for row in rows), "Critical 권고 원장 항목 오류")
    return rows


def required_bindings(row):
    suites = row["suites"].split("·")
    cells = [part.strip() for part in re.split(r"·|,", row["required_cells"])]
    return {(suite, cell) for suite in suites for cell in cells}


def test_binding(row, candidate):
    required = required_bindings(row)
    require(isinstance(candidate, list), "시험 등록은 배열이어야 함")
    indexed = {}
    for case in candidate:
        key = (case["suite"], case["cell"])
        require(key in required and key not in indexed, f"잘못된 시험 등록 {key}")
        require(case["required_scope"] == row["required_cells"], f"설계의 필수 범위 불일치 {key}")
        require(re.fullmatch(r"Test\w+(?:/[^/]+)*", case["test"]) and case["package"].startswith("github.com/codename-dev/codename/"),
                f"실행할 Go 시험 이름 또는 패키지 누락 {key}")
        indexed[key] = case
    return indexed


def observe(evidence, candidate_sha, case, execution):
    require(execution["candidate_sha"] == candidate_sha and execution["dirty"] is False, "다른 SHA 또는 변경된 트리에서 실행")
    require(execution["test"] == case["test"] and execution["package"] == case["package"], "등록된 시험 또는 패키지 불일치")
    require(execution["environment"] and execution["observations"], "실행 환경 또는 직접 관측 누락")
    log_name = execution["log"]
    require(Path(log_name).name == log_name and not (evidence / log_name).is_symlink(), "실행 로그 경로 오류")
    path = evidence / log_name
    require(fingerprint(path) == execution["log_sha256"], "실행 로그 SHA-256 불일치")
    events = [json.loads(line) for line in path.read_text().splitlines()]
    related = [item for item in events if item.get("Package") == case["package"]]
    test = [item for item in related if item.get("Test") == case["test"]]
    terminal = [item for item in test if item["Action"] in ("pass", "fail", "skip")]
    require(sum(item["Action"] == "run" for item in test) == 1 and len(terminal) == 1,
            "실제 단일 시험 실행의 시작 또는 결과 누락")
    finished = terminal[0]
    timestamp = datetime.fromisoformat(finished["Time"])
    require(timestamp.utcoffset() is not None, "시험 결과 시각에 시간대가 없음")
    action = finished["Action"]
    require(action != "pass" or any(item["Action"] == "pass" and "Test" not in item for item in related),
            "Go 패키지 통과 증거 누락")
    status = {"pass": "passed", "fail": "failed", "skip": "unrun"}[action]
    require(status == execution["status"], "기록된 결과와 실행 로그 불일치")
    return dict(execution, finished_at=finished["Time"])


def main(evidence, strict=False):
    evidence.mkdir(parents=True, exist_ok=True)
    sha = git("rev-parse", "HEAD")
    dirty = bool(git("status", "--porcelain"))
    inventory = read_inventory()
    case_file = DIRECTORY / "cases.json"
    registry = read_json(case_file)
    result_file = evidence / "case-executions.json"
    records = read_json(result_file) if result_file.exists() else []
    indexed = {}
    for result in records:
        key = (result["advisory_id"], result["suite"], result["cell"])
        require(key not in indexed, f"중복 실행 결과 {key}")
        indexed[key] = result
    require(registry.keys() <= {row["advisory_id"] for row in inventory}, "등록된 권고 ID가 원장에 없음")
    missing, incomplete = [], []
    for row in inventory:
        advisory = row["advisory_id"]
        cases = test_binding(row, registry.get(advisory, []))
        if not cases:
            missing.append(advisory)
        unbound = sorted(required_bindings(row) - cases.keys())
        outcomes = []
        for key, case in sorted(cases.items()):
            execution = indexed.pop((advisory, *key), None)
            result = observe(evidence, sha, case, execution) if execution else {"status": "unrun"}
            outcomes.append(dict(case, result=result))
        success = not unbound and all(case["result"]["status"] == "passed" for case in outcomes)
        if not success:
            incomplete.append(advisory)
        row.update(cases=outcomes, unbound_cases=unbound, status="passed" if success else "unverified")

    require(not indexed, f"등록되지 않은 시험 실행 {sorted(indexed)}")
    report = {
        "candidate_sha": sha, "dirty": dirty, "inventory_sha256": INVENTORY_SHA,
        "registry_sha256": fingerprint(case_file),
        "ready": not dirty and not incomplete, "missing_tests": missing,
        "incomplete": incomplete, "advisories": inventory,
    }
    (evidence / "rc-security.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"Critical 권고 {len(inventory)}건, 개별 시험 미등록 {len(missing)}건, 증거 미완료 {len(incomplete)}건")
    if missing:
        print("\n".join(missing))
    return int(strict and not report["ready"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("--strict", action="store_true")
    args = parser.parse_args()
    try:
        sys.exit(main(args.directory.resolve(), args.strict))
    except (OSError, ValueError, KeyError, TypeError) as error:
        sys.exit(f"RC 원장 검사 실패 {error}")
