"""Check the license evidence reported for Go modules in deployment binaries."""

import json
from pathlib import Path
import re
import sys


MODULE = "github.com/codename-dev/codename"
ALLOWED = {"Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "MIT"}
STD_LIB = {"stdlib", "go.stdlib"}


def check(path):
    modules = json.loads(path.read_text())["artifacts"]
    if not any(item["type"] == "go-module" and item["name"] == MODULE for item in modules):
        raise SystemExit(f"{path}: 제품 Go 모듈을 SBOM에서 확인할 수 없습니다.")

    failed = False
    for item in modules:
        name = item["name"]
        if item["type"] == "go-module" and name in {MODULE, *STD_LIB}:
            continue
        licenses = [entry.get("spdxExpression") or entry["value"] for entry in item["licenses"]]
        # Even an optional disallowed operand needs a reviewed module-specific decision.
        identifiers = {
            token for expression in licenses for token in re.findall(r"[\w.+-]+", expression)
            if token not in {"AND", "OR"}
        }
        if identifiers and identifiers <= ALLOWED:
            continue
        print(f"{path.name}: {name}@{item['version']} 라이선스 확인 필요 ({', '.join(licenses) or '미확인'})", file=sys.stderr)
        failed = True
    return failed


if __name__ == "__main__":
    sys.exit(int(any([check(Path(path)) for path in sys.argv[1:]])))
