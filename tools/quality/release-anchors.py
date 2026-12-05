"""Keep experimental signing anchors out of the deployment examples and packaging inputs.

The agent upgrade journey (test/integration/agentupgrade) signs with run-scoped anchors under `.test` names. Until an
installer writes `agent-upgrade.json` or `upgrade.json` (rulings/agent-upgrade-keyless-cell.md S4), this gate checks
what the repository ships for those files: every `keyless` block in the deployment examples, decoded as the agent's
and the server's loaders decode it (tools/quality/releaseanchors), names exactly the D-058 issuer and the D-058
identity (organization, repository, workflow and protected release branch of the release defaults) without `.test`
names or lab markers and without duplicate or case-variant keys, every trusted root document among
the packaging inputs is the pinned public good root, and the lab's identity markers appear only in the journey's tests.
"""

import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import subprocess
import sys


SOURCE_TREE = Path(__file__).resolve().parents[2]
# Deployment examples and packaging inputs. The labs under deploy/lab are test environments, not shipped inputs.
SHIPPED = ("deploy/", "RELEASE", "dist/v0.1/")
EXCLUDED = ("deploy/lab/",)
JOURNEY = "test/integration/agentupgrade/"
ISSUER = "https://token.actions.githubusercontent.com"
# The exact D-058 identity of the release defaults that the installer fixes (S4): no pattern and no placeholder passes.
# The agent upgrade journey's T2-10 compares the same value (test/integration/agentupgrade/journey_test.go).
ORGANIZATION, REPOSITORY, WORKFLOW, REF = "codename-dev", "codename", "release.yml", "refs/heads/main"
IDENTITY = f"https://github.com/{ORGANIZATION}/{REPOSITORY}/.github/workflows/{WORKFLOW}@{REF}"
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


def keyless_problems(files):
    """Returns the problems the Go check (tools/quality/releaseanchors) finds in the keyless blocks of the files.

    The check decodes each JSON document of a file as the agent's and the server's loaders do (encoding/json into
    update.Config under "release"), so duplicate keys, keys that differ only in case and escaped keys are judged by
    the value the loader reads, not by the text.
    """
    request = {"identity": IDENTITY, "issuer": ISSUER, "files": [{"name": str(name), "text": text} for name, text in files]}
    environment = dict(os.environ, GOWORK="off", GOTOOLCHAIN="local")
    result = subprocess.run(["go", "run", "./tools/quality/releaseanchors"], cwd=SOURCE_TREE, env=environment,
                            input=json.dumps(request), capture_output=True, text=True, check=False)
    if result.returncode not in (0, 1):
        raise SystemExit(f"keyless 검사 실행 실패: {result.stderr.strip()}")
    return result.stdout.splitlines()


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
    documents = []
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
        documents.append((name, source))
        if trusted_root(source) and hashlib.sha256(path.read_bytes()).hexdigest() not in PUBLIC_GOOD_ROOTS:
            print(f"{name}: 고정한 공개 good trusted root가 아닌 trusted root입니다.", file=sys.stderr)
            failed = True
    for problem in keyless_problems(documents):
        print(f"{problem}.", file=sys.stderr)
        failed = True
    return failed


if __name__ == "__main__":
    sys.exit(main())
