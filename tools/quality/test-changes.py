"""Require a review reason for candidate test weakening or fixture changes."""

import json
import os
from pathlib import Path
import re
import subprocess
import sys


BYPASS = re.compile(
    r"\.\s*Skip(?:f|Now)?\s*\(|\btesting\s*\.\s*Short\s*\(|"
    r"\breturn\b|\.\s*(?:Exit|Goexit)\s*\(|\bfunc\s+TestMain\b"
)
PROTECTED_FILES = {
    "Makefile", "RELEASE", "tools/versions.lock", ".golangci.yml", ".go-arch-lint.yml",
    "api/generate.sh", "db/migrations/sync-blueprint", "test/integration/postgres/sqlc",
    "test/integration/runtime/conformance.go", "test/security/run",
    "internal/workcodec/signing.go", "internal/workcodec/signing_test.go",
}
PROTECTED_TREES = ("scripts/ci/", "tools/quality/", "tools/redocly/", ".github/")

REASON = re.compile(r"^Test change reason:[ \t]*(\S.*)$", re.IGNORECASE | re.MULTILINE)


def git(*args):
    return subprocess.check_output(["git", *args], text=True)


def test_changes(revisions, path, *, added=False, untracked=False):
    if untracked:
        lines = ("+" + line for line in Path(path).read_text().splitlines())
    else:
        diff = git("diff", "--no-ext-diff", "--no-color", "--unified=0", *revisions, "--", path)
        lines = diff.splitlines()
    in_hunk = untracked
    for line in lines:
        if line.startswith("@@ "):
            in_hunk = True
        if not in_hunk or line[:1] not in ("+", "-"):
            continue
        content = line[1:].strip()
        if not added and content.startswith(("//go:build", "// +build")):
            yield f"{path}: 시험 빌드 태그 변경"
        if not content or content.startswith("//") or content in {"{", "}", ")", "},", "),"}:
            continue
        if line.startswith("-"):
            yield f"{path}: 기존 시험 로직 삭제 또는 변경"
        elif BYPASS.search(content):
            yield f"{path}: 시험 건너뛰기 또는 조기 종료 추가"


def candidates(base, head=None):
    revisions = (base, head) if head else (base,)
    changes = git("diff", "--no-renames", "--name-status", "-z", *revisions, "--")
    entries = iter(changes.rstrip("\0").split("\0") if changes else [])
    tracked = list(zip(entries, entries, strict=True))
    untracked = set()
    if not head:
        untracked = set(git("ls-files", "--others", "--exclude-standard", "-z").split("\0")) - {""}
    for status, path in tracked + [("A", path) for path in sorted(untracked)]:
        if path.endswith("_test.go"):
            yield from test_changes(revisions, path, added=status == "A", untracked=path in untracked)
        if (path in PROTECTED_FILES or path.startswith(PROTECTED_TREES)
                or Path(path).parent == Path("test/contract") and path.endswith(".sh")):
            yield f"{path}: 보호된 게이트 정의 변경"
        parts = Path(path).parts
        if status.startswith("D") and {"corpus", "fixtures"}.intersection(parts):
            yield f"{path}: 코퍼스/픽스처 삭제"
        golden = path.endswith((".golden", ".snap")) or {"golden", "testdata", "corpus"}.intersection(parts)
        if golden and status[0] in "MDT":
            yield f"{path}: 기존 골든 파일 변경"


def main_base(base, head):
    if base and base != "0" * 40:
        return base
    ref = "refs/remotes/origin/main"
    if subprocess.run(["git", "show-ref", "--verify", "--quiet", ref]).returncode != 0:
        ref = "refs/heads/main"
    return git("merge-base", ref, head).strip()


def has_reason(base, head):
    if os.environ.get("CI_TEST_CHANGE_REASON", "").strip():
        return True
    event = os.environ.get("GITHUB_EVENT_PATH")
    if event:
        body = json.loads(Path(event).read_text()).get("pull_request", {}).get("body") or ""
        if REASON.search(body):
            return True
    trailers = git("log", "--format=%(trailers:key=Test-Change-Reason,valueonly,unfold=true)", f"{base}..{head}")
    return bool(trailers.strip())


def main(base=None):
    push = os.environ.get("GITHUB_EVENT_NAME") == "push"
    head = os.environ["GITHUB_SHA"] if push else "HEAD"
    if push and not base:
        event = Path(os.environ["GITHUB_EVENT_PATH"])
        base = json.loads(event.read_text())["before"]
    base = main_base(base, head)
    changes = list(dict.fromkeys(candidates(base, head if push else None)))
    if not changes:
        return 0
    for change in changes:
        print(change)
    if has_reason(base, head):
        return 0
    print("PR 본문에 Test change reason: 줄을 적거나 커밋 끝에 Test-Change-Reason: 트레일러를 추가하세요. "
          "로컬에서는 CI_TEST_CHANGE_REASON을 사용할 수 있습니다.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
