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
    # CC-BY-SA-4.0 covers only the repository documentation; the linked Go code is Apache-2.0.
    (
        "github.com/opencontainers/go-digest", "v1.0.0", "LICENSE.docs",
        "sha256:a1d1adec3ba691ef6e377a78bbe9e9e2501f2f4a1723d08857da1ac6564e4fed",
    ): "Apache-2.0",
    # Syft classifies the same documentation-only file when its license database recognizes it.
    ("github.com/opencontainers/go-digest", "v1.0.0", "LICENSE.docs", "CC-BY-SA-4.0"): "Apache-2.0",
    # A test file named after the OpenAPI License object, not a license grant.
    (
        "k8s.io/kube-openapi", "v0.0.0-20260721132016-d427ff9ee9ad", "pkg/validation/spec/license_test.go",
        "sha256:99b8cc6bf35926b4cdf033e003e52957baac91c9fd45358d816f6b8b977e1ccb",
    ): "Apache-2.0",
    # PostgreSQL NoticeResponse protocol message, not a license notice.
    (
        "github.com/jackc/pgx/v5", "v5.13.0", "pgproto3/notice_response.go",
        "sha256:4b9071daf5f9975eb936c370200709bb7433862c5d4a32d21db65620133f4a8e",
    ): "MIT",
    # CNCF CLA section 7 contributor notice for the Apache-2.0 module.
    (
        "sigs.k8s.io/randfill", "v1.0.0", "NOTICE",
        "sha256:69b2d8ca988fc62b41cd6217562c7804aed88826c393f40512e22e4aaa5ea38f",
    ): "Apache-2.0",
}


# D-009 and D-045 allow MPL-2.0 only for unmodified River files; the go.sum hash proves the module is the pinned original.
UNMODIFIED_MPL = {
    ("github.com/riverqueue/river", "v0.51.2"): "h1:lCFmF8zlKftfjDEW6zCtcRamXmCgOFk6XjeJ82gAEh8=",
    ("github.com/riverqueue/river/riverdriver", "v0.51.2"): "h1:hIDg+sRD7h3Xcjy2ozlbDBnjsyLVDbLnB2cWgTR1SoU=",
    ("github.com/riverqueue/river/riverdriver/riverpgxv5", "v0.51.2"): "h1:vLucKpDFLu/w6m8/jQl4NV4bxu1U8iiM835pfPooJ+U=",
    ("github.com/riverqueue/river/rivershared", "v0.51.2"): "h1:d4MU7Az6iMQb9ADhgi9GEoO1ThB7Ou1Oe2EtvRaRIoA=",
    ("github.com/riverqueue/river/rivertype", "v0.51.2"): "h1:2GIvVH6cRJcXtIlba8bHmZDvlcydtND0PZQBHCRyEsw=",
}


def allowed_for(item):
    digest = UNMODIFIED_MPL.get((item["name"], item.get("version")))
    if item["type"] == "go-module" and digest and item.get("metadata", {}).get("h1Digest") == digest:
        return ALLOWED | {"MPL-2.0"}
    return ALLOWED

def reviewed_file(item, entry):
    spdx = entry.get("spdxExpression")
    if item["type"] != "go-module" or (spdx and spdx != entry["value"]):
        return False
    name, version = item["name"], item["version"]
    base = f"file://$GOPATH/pkg/mod/{name}@{version}/"
    urls = entry.get("urls", [])
    if len(urls) != 1 or not urls[0].startswith(base):
        return False
    relative = urls[0][len(base):]
    expected = REVIEWED_FILES.get((name, version, relative, entry["value"]))
    return expected is not None and any(
        other.get("spdxExpression") == expected and base + "LICENSE" in other.get("urls", [])
        for other in item["licenses"]
    )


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
            if not reviewed_file(item, entry) and not mcp_documentation_license(item, entry)
        ]
        # Even an optional disallowed operand needs a reviewed module-specific decision.
        identifiers = {
            token for expression in licenses for token in re.findall(r"[\w.+-]+", expression)
            if token not in {"AND", "OR"}
        }
        if identifiers and identifiers <= allowed_for(item):
            continue
        print(f"{path.name}: {name}@{item['version']} 라이선스 확인 필요 ({', '.join(licenses) or '미확인'})", file=sys.stderr)
        failed = True
    return failed


if __name__ == "__main__":
    sys.exit(int(any([check(Path(path)) for path in sys.argv[1:]])))
