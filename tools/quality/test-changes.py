"""Require a review reason for candidate test weakening or fixture changes."""

import json
import os
from pathlib import Path
import re
import subprocess
import sys


BYPASS = re.compile(r"\.Skip(?:f|Now)?\s*\(|\btesting\s*\.\s*Short\s*\(|\breturn\b")
PROTECTED_FILES = {"Makefile", "tools/versions.lock", ".golangci.yml", ".go-arch-lint.yml"}
PROTECTED_TREES = ("scripts/ci/", "tools/quality/", "tools/redocly/", ".github/")

REASON = re.compile(r"^Test change reason:[ \t]*(\S.*)$", re.IGNORECASE | re.MULTILINE)


def git(*args):
    return subprocess.check_output(["git", *args], text=True)


def test_changes(base, path):
    diff = git("diff", "--no-ext-diff", "--no-color", "--unified=0", base, "--", path)
    in_hunk = False
    for line in diff.splitlines():
        if line.startswith("@@ "):
            in_hunk = True
        if not in_hunk or line[:1] not in ("+", "-"):
            continue
        content = line[1:].strip()
        if content.startswith(("//go:build", "// +build")):
            yield f"{path}: 시험 빌드 태그 변경"
        if not content or content.startswith("//") or content in {"{", "}", ")", "},", "),"}:
            continue
        if line.startswith("-"):
            yield f"{path}: 기존 시험 로직 삭제 또는 변경"
        elif BYPASS.search(content):
            yield f"{path}: 시험 건너뛰기 또는 조기 종료 추가"


def candidates(base):
    changes = git("diff", "--no-renames", "--name-status", "-z", base, "--")
    entries = iter(changes.rstrip("\0").split("\0") if changes else [])
    for status, path in zip(entries, entries, strict=True):
        if path.endswith("_test.go") and not status.startswith("A"):
            yield from test_changes(base, path)
        if (path in PROTECTED_FILES or path.startswith(PROTECTED_TREES)
                or Path(path).parent == Path("test/contract") and path.endswith(".sh")):
            yield f"{path}: 보호된 게이트 정의 변경"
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
