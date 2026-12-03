"""보안 린트가 건너뛸 수 있는 소스와 주석을 검사한다."""

from pathlib import Path
import re
import sys


TOKENS = re.compile(r'//[^\n]*|/\*.*?\*/|`[^`]*`|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'', re.S)
GATE = re.compile(r"\bnosec\b|\bgosec:disable\b|\bnolint\s*:\s*(?:[^\s]*,)?(?:gosec|forbidigo|depguard|all)\b|\bnolint\b(?!\s*:)", re.I)
LAUNCH = re.compile(r"\s*command := exec\.CommandContext\(ctx, executable\.path, args\.\.\.\)\s+// #nosec G204 -- \S.*")
ALLOWED_FILE = Path("internal/platform/execargv/run.go")
GENERATED = re.compile(r"^// Code generated .* DO NOT EDIT\.$", re.M)
GENERATED_FILES = {
    Path("internal/client/cli/catalog.gen.go"),
    Path("internal/client/mcp/bindings.gen.go"),
    Path("internal/cp/rest/forward.gen.go"),
}


def main(root):
    approvals = 0
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root)
        if any(part in {"vendor", ".git", "bin", "dist"} for part in relative.parts):
            continue
        if path.suffix.lower() in {".s", ".syso"} and path.is_file():
            raise SystemExit(f"{relative}: Go 어셈블리·오브젝트 파일은 허용하지 않습니다.")
        if path.suffix != ".go" or not path.is_file():
            continue
        generated_allowed = relative.is_relative_to("internal/gen") or relative in GENERATED_FILES
        source = path.read_bytes().decode("utf-8")
        for token in TOKENS.finditer(source):
            comment = token[0]
            if not comment.startswith(("//", "/*")):
                continue
            if not generated_allowed and GENERATED.search(comment.replace("\r", "")):
                raise SystemExit(f"{relative}: 등록되지 않은 생성 코드 표식")
            if not GATE.search(comment):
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
