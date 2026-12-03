"""Require named tests of one package to pass in `go test -json` events and bind the verdict to the commit.

Usage: required-tests.py EVENTS REPORT PACKAGE TEST...

A required test or subtest that did not pass, any skipped or failed test, and a package without a passing
result (a build failure included) fail the gate. REPORT records the commit, whether the checkout differed from
it, and the tests that passed.
"""

import json
from pathlib import Path
import subprocess
import sys


def revision():
    commit = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    status = subprocess.run(["git", "status", "--porcelain"], capture_output=True, text=True, check=True).stdout
    return commit, status.strip() != ""


def outcomes(events, package):
    result = {"passed": set(), "skipped": set(), "failed": set(), "package": None}
    output, build = {}, []
    with events.open() as stream:
        for line in stream:
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(event, dict):
                continue
            action, test = event.get("Action"), event.get("Test")
            if action == "build-output":
                build.append(event.get("Output", ""))
            if event.get("Package") != package:
                continue
            if action == "output" and test:
                output.setdefault(test, []).append(event.get("Output", ""))
            elif action in ("pass", "skip", "fail") and test:
                result[{"pass": "passed", "skip": "skipped", "fail": "failed"}[action]].add(test)
            elif action in ("pass", "fail"):
                result["package"] = action
    return result, output, build


def main(events, report, package, *required):
    if not required:
        print("필수 시험 이름을 지정하세요.", file=sys.stderr)
        return 2
    result, output, build = outcomes(Path(events), package)
    missing = sorted(set(required) - result["passed"])
    commit, dirty = revision()
    status = "passed" if not (missing or result["skipped"] or result["failed"]) and result["package"] == "pass" else "failed"
    Path(report).write_text(json.dumps({
        "commit": commit, "dirty": dirty, "package": package, "status": status, "required": list(required),
        "passed": sorted(result["passed"]), "skipped": sorted(result["skipped"]), "failed": sorted(result["failed"]),
    }, indent=2, ensure_ascii=False) + "\n")
    if status == "passed":
        print(f"{package}: 필수 시험 {len(required)}개 통과 (커밋 {commit}{', 작업 트리 변경 있음' if dirty else ''})")
        return 0
    print(f"{package}: 필수 시험 미통과 {missing}, 건너뜀 {sorted(result['skipped'])}, 실패 {sorted(result['failed'])}, "
          f"패키지 결과 {result['package']}", file=sys.stderr)
    for test in sorted(result["failed"]):
        print("".join(output.get(test, [])[-40:]), end="", file=sys.stderr)
    print("".join(build[-40:]), end="", file=sys.stderr)
    return 1


if __name__ == "__main__":
    if len(sys.argv) < 5:
        sys.exit(__doc__.splitlines()[2])
    sys.exit(main(*sys.argv[1:]))
