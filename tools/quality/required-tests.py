"""Require named tests of one package to pass in `go test -json` events and bind the verdict to the commit.

Usage: required-tests.py EVENTS REPORT PACKAGE TEST...
       required-tests.py --begin EVENTS

Start the event log with --begin and append go test events. A clean checkout at the same commit is required
at the start and at judgement, with no tracked file touched in between, together with a passing result for
the package and every requested test.
"""

import json
from pathlib import Path
import subprocess
import sys
import time

# `git status` hides ignored files, yet the build compiles every Go file in a package directory and the tests
# load the migrations and the API description from the checkout.
SOURCES = (":(top)*.go", ":(top)*.sql", ":(top)*.yaml")


def git(*args):
    return subprocess.run(["git", *args], capture_output=True, text=True, check=True).stdout


def revision():
    status = git("status", "--porcelain", "--untracked-files=all")
    hidden = git("ls-files", "--others", "--ignored", "--exclude-standard", "--", *SOURCES)
    return git("rev-parse", "HEAD").strip(), (status + hidden).strip() != ""


def start_log(events):
    commit, dirty = revision()
    Path(events).write_text(json.dumps({"Action": "checkout", "Commit": commit, "Dirty": dirty, "Time": time.time_ns()}) + "\n")
    return int(dirty)


def start_binding(stream):
    try:
        event = json.loads(stream.readline())
    except json.JSONDecodeError:
        return None, None, None
    if isinstance(event, dict) and event.get("Action") == "checkout":
        return event.get("Commit"), event.get("Dirty"), event.get("Time")
    return None, None, None


def changed_since(started):
    """Tracked files written after the run began. An edit that was restored leaves no diff, only this trace."""
    root = Path(git("rev-parse", "--show-toplevel").strip())
    changed = []
    for name in filter(None, git("ls-files", "-z", "--full-name", ":(top)").split("\0")):
        try:
            if (root / name).lstat().st_ctime_ns > started:
                changed.append(name)
        except FileNotFoundError:
            continue
    return changed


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
    (start_commit, start_dirty, started), result, output, build = outcomes(Path(events), package)
    missing = sorted(set(required) - result["passed"])
    commit, dirty = revision()
    changed = changed_since(started) if isinstance(started, int) else None
    bound = start_commit == commit and start_dirty is False and not dirty and changed == []
    passed = not (missing or result["skipped"] or result["failed"]) and result["package"] == "pass"
    status = "passed" if bound and passed else "failed"
    Path(report).write_text(json.dumps({
        "commit": commit, "dirty": dirty, "startCommit": start_commit, "startDirty": start_dirty,
        "changedDuringRun": changed,
        "package": package, "status": status, "required": list(required),
        "passed": sorted(result["passed"]), "skipped": sorted(result["skipped"]), "failed": sorted(result["failed"]),
    }, indent=2, ensure_ascii=False) + "\n")
    if status == "passed":
        print(f"{package}: 필수 시험 {len(required)}개 통과 (커밋 {commit})")
        return 0
    if not bound:
        print(f"{package}: 시험 시작과 판정의 깨끗한 커밋이 일치하지 않음 "
              f"({start_commit}, dirty={start_dirty} → {commit}, dirty={dirty}, 실행 중 변경 {changed})", file=sys.stderr)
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
