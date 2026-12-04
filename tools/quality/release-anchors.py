"""Keep experimental signing anchors out of the deployment examples and packaging inputs.

The agent upgrade journey (test/integration/agentupgrade) signs with run-scoped anchors under `.test` names. Until an
installer writes `agent-upgrade.json` or `upgrade.json` (rulings/agent-upgrade-keyless-cell.md S4), this gate checks
what the repository ships for those files: every `keyless` block in the deployment examples names the D-058 issuer and a
`release.yml` workflow on a protected branch without `.test` names or lab markers, every trusted root document among
the packaging inputs is the pinned public good root, and the lab's identity markers appear only in the journey's tests.
"""

import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys


# Deployment examples and packaging inputs. The labs under deploy/lab are test environments, not shipped inputs.
SHIPPED = ("deploy/", "RELEASE", "dist/v0.1/")
EXCLUDED = ("deploy/lab/",)
JOURNEY = "test/integration/agentupgrade/"
ISSUER = "https://token.actions.githubusercontent.com"
IDENTITY = re.compile(r"https://github\.com/[^/\s]+/[^/\s]+/\.github/workflows/release\.yml@refs/heads/[^\s\"]+")
TEST_NAME = re.compile(r"(?i)(?<![\w-])(?:[a-z0-9-]+\.)+test(?![\w.-])")
# Built from parts so that this gate does not carry the markers itself.
LAB_MARKERS = tuple("codename-lab" + suffix for suffix in (".test", "/agent", "-foreign"))
# SHA-256 of the Sigstore public good trusted root the release pins (internal/platform/update/testdata/sigstore).
PUBLIC_GOOD_ROOTS = {"6494e21ea73fa7ee769f85f57d5a3e6a08725eae1e38c755fc3517c9e6bc0b66"}


def tracked():
    paths = subprocess.check_output(["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"], text=True)
    for name in sorted(set(paths.split("\0")) - {""}):
        path = Path(name)
        if path.is_file() and not path.is_symlink():
            yield PurePosixPath(name), path


def shipped(name):
    text = str(name)
    return any(text == root or text.startswith(root) for root in SHIPPED) and not text.startswith(EXCLUDED)


def keyless_blocks(source):
    """Yields (line, block) for every JSON object that follows a "keyless" key."""
    for match in re.finditer(r'"keyless"\s*:\s*\{', source):
        depth, start = 0, match.end() - 1
        for index in range(start, len(source)):
            depth += {"{": 1, "}": -1}.get(source[index], 0)
            if depth == 0:
                yield source.count("\n", 0, match.start()) + 1, source[start:index + 1]
                break


def keyless_problems(block):
    problems = []
    issuer = re.search(r'"issuer"\s*:\s*"([^"]*)"', block)
    identity = re.search(r'"identity"\s*:\s*"([^"]*)"', block)
    if not issuer or issuer.group(1) != ISSUER:
        problems.append(f"issuer가 {ISSUER}가 아닙니다")
    if not identity or not (IDENTITY.fullmatch(identity.group(1)) or "<" in identity.group(1)):
        problems.append("identity가 보호 브랜치의 release.yml 신원이 아닙니다")
    if TEST_NAME.search(block) or any(marker in block for marker in LAB_MARKERS):
        problems.append(".test 이름이나 실험 표식이 있습니다")
    return problems


def trusted_root(source):
    try:
        document = json.loads(source)
    except ValueError:
        return False
    return isinstance(document, dict) and (
        "trustedroot" in str(document.get("mediaType", "")).lower()
        or {"certificateAuthorities", "tlogs"} <= document.keys())


def main():
    failed = False
    for name, path in tracked():
        try:
            source = path.read_text()
        except UnicodeDecodeError:
            continue
        if not str(name).startswith(JOURNEY) and any(marker in source for marker in LAB_MARKERS):
            print(f"{name}: 업그레이드 실험 표식이 여정 시험 밖에 있습니다.", file=sys.stderr)
            failed = True
        if not shipped(name):
            continue
        for line, block in keyless_blocks(source):
            for problem in keyless_problems(block):
                print(f"{name}:{line}: keyless 설정의 {problem}.", file=sys.stderr)
                failed = True
        if trusted_root(source) and hashlib.sha256(path.read_bytes()).hexdigest() not in PUBLIC_GOOD_ROOTS:
            print(f"{name}: 고정한 공개 good trusted root가 아닌 trusted root입니다.", file=sys.stderr)
            failed = True
    return failed


if __name__ == "__main__":
    sys.exit(main())
