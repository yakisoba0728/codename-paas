"""Compare deployment image references with the reviewed image lock."""

from pathlib import Path
import re
import sys


IMAGE = re.compile(r"([a-zA-Z0-9._:/-]+)@(sha256:[a-zA-Z0-9]+)")


def allowed_images():
    images = {}
    for line in Path("tools/versions.lock").read_text().splitlines():
        if line.startswith("image|"):
            _, _, tagged, digest, *_ = line.split("|")
            images[tagged] = digest
            images[tagged.rsplit(":", 1)[0]] = digest
    return images


def main():
    allowed = allowed_images()
    mismatches = []
    for path in sorted(Path("deploy").rglob("*")):
        if not path.is_file():
            continue
        for lineno, line in enumerate(path.read_text().splitlines(), 1):
            for name, digest in IMAGE.findall(line):
                if allowed.get(name) != digest:
                    mismatches.append(f"{path}:{lineno}: {name}@{digest} 핀이 tools/versions.lock과 다릅니다.")
    for mismatch in mismatches:
        print(mismatch, file=sys.stderr)
    return bool(mismatches)


if __name__ == "__main__":
    sys.exit(main())
