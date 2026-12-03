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
    # Copyright notices and a CI workflow classified as licenses by name.
    (
        "github.com/theupdateframework/go-tuf/v2", "v2.6.0", "NOTICE",
        "sha256:86ce5e2bb72f603a8849e085524022bdac6668df4f0baca507033610237365f3",
    ): "Apache-2.0",
    (
        "github.com/aws/aws-sdk-go-v2", "v1.49.0", "NOTICE.txt",
        "sha256:a6e830174d62dafad3a718384772ea1f4c0e27989f050932dc442a5e3ddad080",
    ): "Apache-2.0",
    (
        "github.com/aws/aws-sdk-go-v2", "v1.49.0", ".github/workflows/license-check.yml",
        "sha256:f19d6aac3a063b4ea43196472248ff68e277b7c2a9e0a193799134677d496cda",
    ): "Apache-2.0",
    (
        "github.com/aws/smithy-go", "v1.28.11", "NOTICE",
        "sha256:d4290ed64c2edd0fce1d84e3f9dfb2881240fe534def76b8cd29ed6af683e287",
    ): "Apache-2.0",
    # The pinned SQLite stack includes notices, a logo attribution, and SQLite's public-domain dedication.
    (
        "modernc.org/libc", "v1.80.1", "LICENSE-3RD-PARTY.md",
        "sha256:f597097efe3d97021f89170746bd3a0fb9a8b6fb26b82043ed68a4e0283bee6c",
    ): "BSD-3-Clause",
    (
        "modernc.org/memory", "v1.12.1", "LICENSE-LOGO",
        "sha256:5ae5bee3072a841376451b48d8cfcec7188e10543926d5870828d36c8a750dc5",
    ): "BSD-3-Clause",
    (
        "modernc.org/sqlite", "v1.64.0", "LICENSE-SQLITE",
        "sha256:8438c9c89b849131ead81d5435cb97fcf052df5b0b286dda8a2d4c29e6cb3fd0",
    ): "BSD-3-Clause",
    (
        "modernc.org/sqlite", "v1.64.0", "LICENSE-3RD-PARTY.md",
        "sha256:f4a00ade8f4057ab0ea49097d9c459df8559fcf10ca78da0c950343fb7428d37",
    ): "BSD-3-Clause",

}


# Content-addressed files that contain attribution only or configure CI.
# These are not license grants, regardless of which module reports them.
NON_LICENSE_FILES = {
    ("NOTICE.txt", "sha256:a6e830174d62dafad3a718384772ea1f4c0e27989f050932dc442a5e3ddad080"),
    ("NOTICE", "sha256:d4290ed64c2edd0fce1d84e3f9dfb2881240fe534def76b8cd29ed6af683e287"),
    (".github/workflows/license-check.yml", "sha256:f19d6aac3a063b4ea43196472248ff68e277b7c2a9e0a193799134677d496cda"),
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

LICENSE_FILES = {("github.com/aws/aws-sdk-go-v2", "v1.49.0"): "LICENSE.txt"}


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
    license_file = LICENSE_FILES.get((name, version), "LICENSE")
    return expected is not None and any(
        other.get("spdxExpression") == expected and base + license_file in other.get("urls", [])
        for other in item["licenses"]
    )


def non_license_file(item, entry):
    if item["type"] != "go-module" or entry.get("spdxExpression"):
        return False
    base = f"file://$GOPATH/pkg/mod/{item['name']}@{item['version']}/"
    urls = entry.get("urls", [])
    return bool(urls) and all(
        url.startswith(base) and (url[len(base):], entry["value"]) in NON_LICENSE_FILES for url in urls
    )


def libc_test_license(item, entry):
    module, version = "modernc.org/libc", "v1.80.1"
    if item["type"] != "go-module" or (item["name"], item["version"]) != (module, version):
        return False
    if item.get("metadata", {}).get("h1Digest") != "h1:ejn7HtTV3GknNKbklqWQ1nvUrfX8mTxs1D+xp/JQwy4=":
        return False
    base = f"file://$GOPATH/pkg/mod/{module}@{version}/"
    relative = "testdata/nsz.repo.hu/libc-test/src/math/crlibm/COPYING"
    if entry.get("spdxExpression") != "GPL-2.0-only" or entry.get("urls") != [base + relative]:
        return False
    if not any(other.get("spdxExpression") == "BSD-3-Clause" and base + "LICENSE" in other.get("urls", [])
               for other in item["licenses"]):
        return False
    cache = os.getenv("SYFT_GOLANG_LOCAL_MOD_CACHE_DIR")
    if not cache:
        return False
    # The agent links the Go libc packages, whose build does not include the C test fixture.
    try:
        digest = hashlib.sha256((Path(cache) / f"{module}@{version}" / relative).read_bytes()).hexdigest()
    except OSError:
        return False
    return digest == "dcc100d4161cc0b7177545ab6e47216f84857cda3843847c792a25289852dcaa"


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
            if not any(exclude(item, entry) for exclude in (
                non_license_file, reviewed_file, mcp_documentation_license, libc_test_license,
            ))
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
