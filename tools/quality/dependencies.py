"""Check the documented direct module pins against go.mod."""

import json
from pathlib import Path
import re
import subprocess
import sys


def main():
    module = json.loads(subprocess.check_output(["go", "mod", "edit", "-json"]))
    required = {item["Path"]: item["Version"] for item in module["Require"] if not item.get("Indirect", False)}
    document = Path("DEPENDENCIES.md").read_text()
    documented = dict(re.findall(r"^\| `([^`]+)` \| `([^`]+)` \|", document, re.MULTILINE))
    for name in sorted(required.keys() | documented.keys()):
        if documented.get(name) != required.get(name):
            print(f"{name}: go.mod={required.get(name)}, DEPENDENCIES.md={documented.get(name)}", file=sys.stderr)
    return documented != required


if __name__ == "__main__":
    sys.exit(main())
