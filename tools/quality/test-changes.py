"""Require a review reason for candidate test weakening or fixture changes."""

import json
import os
from pathlib import Path
import re
import subprocess
import sys


REASON = re.compile(r"^Test change reason:[ \t]*(\S.*)$", re.IGNORECASE | re.MULTILINE)


def git(*args):
    return subprocess.check_output(["git", *args], text=True)


def candidates(base):
    diff = git("diff", "--no-ext-diff", "--no-color", "--unified=0", base, "--", "*_test.go")
    path = ""
    for line in diff.splitlines():
        if line.startswith("--- a/"):
            path = line[6:]
        elif line.startswith("--- "):
            path = ""
        elif path and line.startswith("-"):
            removed = line[1:].strip()
            if removed and not removed.startswith("//") and removed not in {"{", "}", ")", "},", "),"}:
                yield f"{path}: 기존 시험 로직 삭제 또는 변경"

    changes = git("diff", "--no-renames", "--name-status", "-z", base, "--")
    entries = iter(changes.rstrip("\0").split("\0") if changes else [])
    for status, path in zip(entries, entries, strict=True):
        parts = Path(path).parts
        if status.startswith("D") and {"corpus", "fixtures"}.intersection(parts):
            yield f"{path}: 코퍼스/픽스처 삭제"
        golden = path.endswith((".golden", ".snap")) or {"golden", "testdata", "corpus"}.intersection(parts)
        if golden and status[0] in "MDT":
            yield f"{path}: 기존 골든 파일 변경"


def has_reason():
    if os.environ.get("CI_TEST_CHANGE_REASON", "").strip():
        return True
    event = os.environ.get("GITHUB_EVENT_PATH")
    if not event:
        return False
    body = json.loads(Path(event).read_text()).get("pull_request", {}).get("body") or ""
    return bool(REASON.search(body))


def main(base):
    changes = list(dict.fromkeys(candidates(base)))
    if not changes:
        return 0
    for change in changes:
        print(change)
    if has_reason():
        return 0
    print("PR 본문에 Test change reason: 줄로 변경 사유를 적어야 합니다.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
