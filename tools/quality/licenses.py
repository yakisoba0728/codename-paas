"""Check the license evidence reported for Go modules in deployment binaries."""

import hashlib
import json
import os
from pathlib import Path
import re
import sys


MODULE = "github.com/codename-dev/codename"
ALLOWED = {"Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "MIT"}
STD_LIB = {"stdlib", "go.stdlib"}


def mcp_documentation_license(item, entry):
    module, version = "github.com/modelcontextprotocol/go-sdk", "v1.9.0"
    if item["type"] != "go-module" or (item["name"], item["version"]) != (module, version):
        return False
    license_url = f"file://$GOPATH/pkg/mod/{module}@{version}/LICENSE"
    if entry.get("spdxExpression") != "CC-BY-4.0" or entry.get("urls") != [license_url]:
        return False
    source_licenses = {
        other.get("spdxExpression") for other in item["licenses"] if other.get("urls") == [license_url]
    }
    cache = os.getenv("SYFT_GOLANG_LOCAL_MOD_CACHE_DIR")
    if not cache or source_licenses != {"Apache-2.0", "MIT", "CC-BY-4.0"}:
        return False
    # The pinned LICENSE limits CC-BY-4.0 to documentation, excluding specifications.
    license_path = Path(cache) / f"{module}@{version}" / "LICENSE"
    try:
        digest = hashlib.sha256(license_path.read_bytes()).hexdigest()
    except OSError:
        return False
    return digest == "af679003d933f045393a6a029f43da113f9ae364eac651d9ae268392985580f5"


def check(path):
    modules = json.loads(path.read_text())["artifacts"]
    if not any(item["type"] == "go-module" and item["name"] == MODULE for item in modules):
        raise SystemExit(f"{path}: 제품 Go 모듈을 SBOM에서 확인할 수 없습니다.")

    failed = False
    for item in modules:
        name = item["name"]
        if item["type"] == "go-module" and name in {MODULE, *STD_LIB}:
            continue
        licenses = [
            entry.get("spdxExpression") or entry["value"]
            for entry in item["licenses"]
            if not mcp_documentation_license(item, entry)
        ]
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
