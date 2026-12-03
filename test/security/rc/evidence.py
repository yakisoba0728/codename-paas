"""Bind the RC advisory inventory to this execution without inferring coverage."""

import csv
import hashlib
import json
from pathlib import Path
import re
import sys


def main(evidence):
    manifest = Path(__file__).with_name("advisories.tsv")
    with manifest.open(encoding="utf-8", newline="") as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    if (len(rows) != 96 or len({row["advisory_id"] for row in rows}) != 96
            or any(not all(row.values()) for row in rows)):
        raise ValueError("Critical 권고 원장 96건, 고유 ID 및 매핑 확인 실패")
    source = Path("../final/06-quality-release.md")
    if source.is_file():
        section = source.read_text().split("#### Critical 96건 방어 회귀 원장", 1)[1].split("#### 제품 고유 보안 회귀 원장", 1)[0]
        authored = [tuple(re.split(r"\s+\|\s+", line.strip("| "))[:4])
                    for line in section.splitlines() if line.startswith(("| GHSA-", "| CVE-"))]
        if authored != [tuple(row.values()) for row in rows]:
            raise ValueError("Critical 권고 원장이 06-quality-release.md와 다름")

    result = json.loads((evidence / "e2e-results.json").read_text())
    for row in rows:
        e2e = re.findall(r"E2E-\d{2}", row["suites"])
        if set(e2e) - result["scenarios"].keys():
            raise ValueError(f'{row["advisory_id"]}: 연결된 E2E 시나리오 누락')
        row.update(status="unrun", scenario_status={key: result["scenarios"][key]["status"] for key in e2e})
    report = {
        "candidate_sha": result["candidate_sha"],
        "dirty": result["dirty"],
        "binary_digests": result["binary_digests"],
        "inventory_sha256": hashlib.sha256(manifest.read_bytes()).hexdigest(),
        "ready": False,
        "unrun": len(rows),
        "reason": "권고 및 필수 셀 단위의 실제 후보 아티팩트 관측이 필요",
        "advisories": rows,
    }
    (evidence / "rc-security.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
