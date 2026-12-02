"""Check the license evidence reported for Go modules in deployment binaries."""

import json
from pathlib import Path
import re
import sys


MODULE = "github.com/codename-dev/codename"
ALLOWED = {"Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "MIT"}
STD_LIB = {"stdlib", "go.stdlib"}


# Syft treats the OpenAPI License type as a license document and hashes the YAML notice, whose MIT and Apache-2.0 terms are both allowed.
REVIEWED_FILES = {
    (
        "github.com/getkin/kin-openapi", "v0.153.0", "openapi3/license.go",
        "sha256:f03c4ca07f75350cd046bb70344cf31e9ebff3e22bda9be4be92fcd6491715f8",
    ): "MIT",
    (
        "go.yaml.in/yaml/v4", "v4.0.0", "NOTICE",
        "sha256:257bb2d062ee0b9226e3b5f9c3c5d6aa3d38a450df27a9e060f061d4d4a4eb6f",
    ): "Apache-2.0",
}


def reviewed_file(item, entry):
    if item["type"] != "go-module" or entry.get("spdxExpression"):
        return False
    name, version = item["name"], item["version"]
    base = f"file://$GOPATH/pkg/mod/{name}@{version}/"
    urls = entry.get("urls", [])
    if len(urls) != 1 or not urls[0].startswith(base):
        return False
    relative = urls[0][len(base):]
    expected = REVIEWED_FILES.get((name, version, relative, entry["value"]))
    return expected is not None and any(
        other.get("spdxExpression") == expected and other.get("urls") == [base + "LICENSE"]
        for other in item["licenses"]
    )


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
            if not reviewed_file(item, entry)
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
