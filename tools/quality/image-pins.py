"""Compare literal image references in repository sources with the image lock."""

from collections import defaultdict
from pathlib import Path
import re
import subprocess
import sys


IMAGE = re.compile(
    r"(?<![\w./:-])(?P<repo>[a-z0-9][a-z0-9._/-]*(?::[0-9]+/[a-z0-9._/-]+)?)"
    r"(?P<tag>:[a-zA-Z0-9_][a-zA-Z0-9_.-]*)?(?P<digest>@[a-zA-Z0-9_:+.-]*)?"
)
HELM_DIGEST = re.compile(r"(?<![\w.])([\w.]*\bimage\.digest)=[\"']?([^\s\"')\\]*)")
PROFILE = Path("test/integration/kubernetes/profile.sh")
PROFILE_PINS = {
    "image.digest": ("cert-manager-controller", "traefik"),
    "webhook.image.digest": ("cert-manager-webhook",),
    "cainjector.image.digest": ("cert-manager-cainjector",),
    "startupapicheck.image.digest": ("cert-manager-startupapicheck",),
}
GENERATED = re.compile(r"(?m)^// Code generated .* DO NOT EDIT\.$")


def canonical(repo):
    if "/" not in repo:
        return f"docker.io/library/{repo}"
    host = repo.split("/", 1)[0]
    if "." not in host and ":" not in host and host != "localhost":
        return f"docker.io/{repo}"
    if repo.startswith("docker.io/") and repo.count("/") == 1:
        return "docker.io/library/" + repo.removeprefix("docker.io/")
    return repo


def allowed_images():
    images, digests = {}, {}
    for line in Path("tools/versions.lock").read_text().splitlines():
        if line.startswith("image|"):
            _, key, reference, digest, *_ = line.split("|")
            repo, sep, tag = reference.rpartition(":")
            if not sep or "/" in tag:
                repo, tag = reference, ""
            images[canonical(repo)] = (f":{tag}" if tag else "", f"@{digest}")
            digests[key] = digest
    return images, digests


def source_paths():
    paths = subprocess.check_output(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"], text=True,
    )
    for name in sorted(set(paths.split("\0")) - {""}):
        path = Path(name)
        if (path == Path("tools/versions.lock") or path.suffix in {".md", ".rst", ".sum"}
                or {"testdata", "__pycache__"}.intersection(path.parts)):
            continue
        if path.is_file() and not path.is_symlink():
            yield path


def mismatches(path, source, allowed, digests):
    seen = defaultdict(int)
    for lineno, line in enumerate(source.splitlines(), 1):
        for match in IMAGE.finditer(line):
            repo, tag, digest = match.groups()
            expected = allowed.get(canonical(repo))
            if not digest and (not tag or not expected):
                continue
            if digest and not expected and (not digest.startswith("@sha256:") or len(digest) == 8):
                continue
            if expected and digest == expected[1] and tag in (None, expected[0]):
                continue
            yield f"{path}:{lineno}: {match[0]} 이미지 핀이 tools/versions.lock과 다릅니다."
        for key, digest in HELM_DIGEST.findall(line):
            keys = PROFILE_PINS.get(key, ()) if path == PROFILE else ()
            index = seen[key]
            seen[key] += 1
            if index >= len(keys) or digest != digests.get(keys[index]):
                yield f"{path}:{lineno}: {key}={digest} 핀이 tools/versions.lock과 다릅니다."
    if path == PROFILE:
        for key, keys in PROFILE_PINS.items():
            if seen[key] < len(keys):
                yield f"{path}: {key} 이미지 핀이 누락되었습니다."


def main():
    allowed, digests = allowed_images()
    failed = False
    for path in source_paths():
        try:
            source = path.read_text()
        except UnicodeDecodeError:
            continue
        if "\0" in source or GENERATED.search(source[:2048]):
            continue
        for message in mismatches(path, source, allowed, digests):
            print(message, file=sys.stderr)
            failed = True
    return failed


if __name__ == "__main__":
    sys.exit(main())
