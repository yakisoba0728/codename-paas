"""지정 보안 규칙의 예외를 단일 고정 argv 호출로 제한한다."""

from pathlib import Path
import re
import sys


TOKENS = re.compile(r'//[^\n]*|/\*.*?\*/|`[^`]*`|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'', re.S)
GATE = re.compile(r"\bnosec\b|\bgosec:disable\b|\bnolint\s*:\s*(?:[^\s]*,)?(?:gosec|forbidigo|depguard|all)\b|\bnolint\b(?!\s*:)", re.I)
LAUNCH = re.compile(r"\s*command := exec\.CommandContext\(ctx, executable\.path, args\.\.\.\)\s+// #nosec G204 -- \S.*")
ALLOWED_FILE = Path("internal/platform/execargv/run.go")


def main(root):
    approvals = 0
    for path in sorted(root.rglob("*.go")):
        relative = path.relative_to(root)
        if any(part in {"vendor", ".git", "bin", "dist"} for part in relative.parts):
            continue
        source = path.read_text()
        for token in TOKENS.finditer(source):
            comment = token[0]
            if not comment.startswith(("//", "/*")) or not GATE.search(comment):
                continue
            before = source.rfind("\n", 0, token.start()) + 1
            line = source[before:token.end()]
            if relative == ALLOWED_FILE and LAUNCH.fullmatch(line) and approvals == 0:
                approvals += 1
            else:
                number = source.count("\n", 0, token.start()) + 1
                raise SystemExit(f"{relative}:{number} 보안 린트 예외 위반")
    print(f"보안 린트 예외 {approvals}건 확인")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
