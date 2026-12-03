"""Patch the pinned oapi-codegen inline template to decode the embedded specification on first use.

Each edit must match the template exactly once, and only the replaced cache function may disappear,
so a changed upstream template fails here before any generated file is replaced.
"""

import re
import sys
from pathlib import Path


EDITS = (
    ("\nvar rawSpec = decodeSpecCached()\n", "\nvar rawSpec = sync.OnceValues(decodeSpec)\n"),
    (
        "\n// a naive cache of the decoded OpenAPI spec\n"
        "func decodeSpecCached() func() ([]byte, error) {\n"
        "\tdata, err := decodeSpec()\n"
        "\treturn func() ([]byte, error) {\n"
        "\t\treturn data, err\n"
        "\t}\n"
        "}\n",
        "\n",
    ),
    ("cached at package init time", "cached on first use"),
)
FUNCTION = re.compile(r"^func (\w+)\(", re.MULTILINE)


def main(source, target):
    template = Path(source).read_text()
    patched = template
    for old, new in EDITS:
        if patched.count(old) != 1:
            return fail(f"{old.strip().splitlines()[0]!r}이(가) 정확히 한 번 나오지 않습니다")
        patched = patched.replace(old, new)
    kept = [name for name in FUNCTION.findall(template) if name != "decodeSpecCached"]
    if FUNCTION.findall(patched) != kept or "decodeSpecCached" in patched:
        return fail("패치 뒤 함수 목록이 decodeSpecCached만 뺀 원본과 다릅니다")
    Path(target).write_text(patched)
    return 0


def fail(reason):
    print(f"oapi-codegen inline.tmpl이 명세 지연 디코드 패치와 맞지 않습니다: {reason}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
