"""Check the documented direct module pins and the locked modules against go.mod."""

import json
from pathlib import Path
import re
import subprocess
import sys


def main():
    module = json.loads(subprocess.check_output(["go", "mod", "edit", "-json"]))
    versions = {item["Path"]: item["Version"] for item in module["Require"]}
    required = {item["Path"]: item["Version"] for item in module["Require"] if not item.get("Indirect", False)}
    document = Path("DEPENDENCIES.md").read_text()
    documented = dict(re.findall(r"^\| `([^`]+)` \| `([^`]+)` \|", document, re.MULTILINE))
    for name in sorted(required.keys() | documented.keys()):
        if documented.get(name) != required.get(name):
            print(f"{name}: go.mod={required.get(name)}, DEPENDENCIES.md={documented.get(name)}", file=sys.stderr)
    rows = (line.split("|") for line in Path("tools/versions.lock").read_text().splitlines())
    locked = {row[1]: row[2] for row in rows if row[0] == "module"}
    stale = sorted(name for name, version in locked.items() if versions.get(name) != version)
    for name in stale:
        print(f"{name}: go.mod={versions.get(name)}, tools/versions.lock={locked[name]}", file=sys.stderr)
    return documented != required or bool(stale)


if __name__ == "__main__":
    sys.exit(main())
