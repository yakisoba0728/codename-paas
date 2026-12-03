"""Require named tests of one package to pass in `go test -json` events and bind the verdict to the commit.

Usage: required-tests.py EVENTS REPORT PACKAGE TEST...
       required-tests.py --begin EVENTS

Start the event log with --begin and append go test events. A clean checkout at the same commit is required
at the start and at judgement, together with a passing result for the package and every requested test.
"""

import json
from pathlib import Path
import subprocess
import sys


def revision():
    commit = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    status = subprocess.run(["git", "status", "--porcelain", "--untracked-files=all"],
                            capture_output=True, text=True, check=True).stdout
    return commit, status.strip() != ""


def start_log(events):
    commit, dirty = revision()
    Path(events).write_text(json.dumps({"Action": "checkout", "Commit": commit, "Dirty": dirty}) + "\n")
    return int(dirty)


def start_binding(stream):
    try:
        event = json.loads(stream.readline())
    except json.JSONDecodeError:
        return None, None
    if isinstance(event, dict) and event.get("Action") == "checkout":
        return event.get("Commit"), event.get("Dirty")
    return None, None


def outcomes(events, package):
    result = {"passed": set(), "skipped": set(), "failed": set(), "package": None}
    output, build = {}, []
    with events.open() as stream:
        binding = start_binding(stream)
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
    return binding, result, output, build


def main(events, report, package, *required):
    if not required:
        print("필수 시험 이름을 지정하세요.", file=sys.stderr)
        return 2
    (start_commit, start_dirty), result, output, build = outcomes(Path(events), package)
    missing = sorted(set(required) - result["passed"])
    commit, dirty = revision()
    bound = start_commit == commit and start_dirty is False and not dirty
    passed = not (missing or result["skipped"] or result["failed"]) and result["package"] == "pass"
    status = "passed" if bound and passed else "failed"
    Path(report).write_text(json.dumps({
        "commit": commit, "dirty": dirty, "startCommit": start_commit, "startDirty": start_dirty,
        "package": package, "status": status, "required": list(required),
        "passed": sorted(result["passed"]), "skipped": sorted(result["skipped"]), "failed": sorted(result["failed"]),
    }, indent=2, ensure_ascii=False) + "\n")
    if status == "passed":
        print(f"{package}: 필수 시험 {len(required)}개 통과 (커밋 {commit})")
        return 0
    if not bound:
        print(f"{package}: 시험 시작과 판정의 깨끗한 커밋이 일치하지 않음 "
              f"({start_commit}, dirty={start_dirty} → {commit}, dirty={dirty})", file=sys.stderr)
    print(f"{package}: 필수 시험 미통과 {missing}, 건너뜀 {sorted(result['skipped'])}, 실패 {sorted(result['failed'])}, "
          f"패키지 결과 {result['package']}", file=sys.stderr)
    for test in sorted(result["failed"]):
        print("".join(output.get(test, [])[-40:]), end="", file=sys.stderr)
    print("".join(build[-40:]), end="", file=sys.stderr)
    return 1


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--begin":
        sys.exit(start_log(sys.argv[2]))
    if len(sys.argv) < 5:
        sys.exit(__doc__.splitlines()[2])
    sys.exit(main(*sys.argv[1:]))
