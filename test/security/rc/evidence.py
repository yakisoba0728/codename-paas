"""Run the registered Critical advisory cases on an export of the candidate commit and join them with the inventory."""
import argparse
import csv
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

DIRECTORY = Path(__file__).resolve().parent
REPO = DIRECTORY.parents[2]
INVENTORY_SHA = "36ed680320d0fc1916f703340f3af52378b72d8f6c2d9da396bdf8da56f4694f"
MODULE = "github.com/codename-dev/codename"
BUILD_TAGS = {"e2e", "integration"}
LATER = "후속 버전(미출시) 셀"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def git(*args):
    return subprocess.check_output(["git", "-C", REPO, *args], text=True).strip()


def candidate():
    return git("rev-parse", "HEAD"), bool(git("status", "--porcelain"))


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def write_json(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def fingerprint(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read_inventory():
    inventory = DIRECTORY / "advisories.tsv"
    require(fingerprint(inventory) == INVENTORY_SHA, "Critical 권고 인벤토리 SHA-256 불일치")
    with inventory.open(encoding="utf-8", newline="") as source:
        rows = list(csv.DictReader(source, delimiter="\t"))
    require(len(rows) == 96 and len({row["advisory_id"] for row in rows}) == 96
            and all(all(row.values()) for row in rows), "Critical 권고 원장 항목 오류")
    return rows


def version(name):
    return tuple(int(part) for part in name.removeprefix("v").split("."))


def cells(scope):
    parsed, current = [], None
    for item in re.split(r"\s*[·,]\s*", scope.strip()):
        match = re.fullmatch(r"(v?\d+\.\d+) (\S.*)", item)
        current, surface = match.groups() if match else (current, item)
        require(current and surface, f"버전을 알 수 없는 필수 셀 {scope}")
        if f"{current} {surface}" not in parsed:
            parsed.append(f"{current} {surface}")
    return parsed


def required_bindings(row):
    return {(suite, cell) for suite in row["suites"].split("·") for cell in cells(row["required_cells"])}


def released(binding, release):
    return version(binding[1].split(" ", 1)[0]) <= version(release)


def registered(row, candidate):
    advisory, required = row["advisory_id"], required_bindings(row)
    require(isinstance(candidate, list), "시험 등록은 배열이어야 함")
    indexed = {}
    for case in candidate:
        key = (case["suite"], case["cell"])
        require(key in required and key not in indexed, f"잘못된 시험 등록 {advisory} {key}")
        require(case["required_scope"] == row["required_cells"], f"설계의 필수 범위 불일치 {advisory} {key}")
        require(re.fullmatch(rf"{re.escape(MODULE)}(?:/[\w-][\w.-]*)+", case["package"], re.ASCII),
                f"Go 패키지 경로 오류 {advisory} {key}")
        require(re.fullmatch(r"Test\w*(?:/[^/\s]+)+", case["test"]) and advisory in case["test"].split("/")[1:],
                f"권고 ID를 하위 시험 이름에 둔 Go 시험이 아님 {advisory} {key}")
        tags = case.get("tags", [])
        require(isinstance(tags, list) and tags == sorted(set(tags)) and set(tags) <= BUILD_TAGS,
                f"허용하지 않은 빌드 태그 {advisory} {key}")
        indexed[key] = case
    return indexed


def group(case):
    return case["package"], tuple(case.get("tags", []))


def go(arguments, directory, **options):
    environment = dict(os.environ, GOWORK="off", GOTOOLCHAIN="local")
    return subprocess.run(["go", *arguments], cwd=directory, env=environment, check=False, **options)


def export(sha, destination):
    with subprocess.Popen(["git", "-C", REPO, "archive", "--format=tar", sha], stdout=subprocess.PIPE) as archive:
        with tarfile.open(fileobj=archive.stdout, mode="r|") as tar:
            tar.extractall(destination, filter="data")
    require(archive.returncode == 0, "후보 커밋 내보내기 실패")


def execute(evidence, sha, cases):
    logs = evidence / "rc-go-test"
    if logs.exists() or logs.is_symlink():
        shutil.rmtree(logs)
    logs.mkdir()
    tests = {}
    for case in cases:
        tests.setdefault(group(case), set()).add(case["test"].split("/", 1)[0])
    if not tests:
        return {}
    probe = go(["env", "GOVERSION", "GOOS", "GOARCH"], REPO, capture_output=True, text=True)
    require(probe.returncode == 0, "Go 도구 정보를 읽지 못함")
    toolchain = dict(zip(("go", "os", "arch"), probe.stdout.split()))
    runs = {}
    with tempfile.TemporaryDirectory(prefix="rc-ledger.") as scratch:
        source = Path(scratch) / "source"
        export(sha, source)
        for (package, tags), names in sorted(tests.items()):
            name = package.removeprefix(MODULE + "/").replace("/", ".") + "".join(f"+{tag}" for tag in tags)
            binary, log = Path(scratch) / f"{name}.test", logs / f"{name}.json"
            run = {"environment": dict(toolchain, tags=list(tags))}
            built = go(["test", "-c", "-trimpath", "-mod=readonly", f"-tags={','.join(tags)}", "-o", str(binary), package],
                       source, capture_output=True, text=True)
            if built.returncode or not binary.is_file():
                sys.stderr.write(built.stderr)
                runs[package, tags] = dict(run, failure="후보 커밋의 시험 바이너리 빌드 실패")
                continue
            with log.open("wb") as output:
                go(["tool", "test2json", "-t", "-p", package, str(binary), "-test.v=test2json", "-test.paniconexit0",
                    "-test.timeout=10m0s", f"-test.run=^({'|'.join(sorted(names))})$"],
                   source / package.removeprefix(MODULE + "/"), stdout=output)
            events = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
            runs[package, tags] = dict(run, candidate_digest=f"sha256:{fingerprint(binary)}", events=events,
                                       log=f"{logs.name}/{log.name}", log_sha256=fingerprint(log),
                                       passed=any(item["Action"] == "pass" and "Test" not in item for item in events))
    return runs


def observe(case, run):
    result = {key: run[key] for key in ("candidate_digest", "log", "log_sha256", "environment") if key in run}
    if "failure" in run:
        return dict(result, status="failed", reason=run["failure"])
    test = [item for item in run["events"] if item.get("Package") == case["package"] and item.get("Test") == case["test"]]
    terminal = [item for item in test if item["Action"] in ("pass", "fail", "skip")]
    if sum(item["Action"] == "run" for item in test) != 1 or len(terminal) != 1:
        return dict(result, status="unrun", reason="후보 커밋에서 등록한 시험이 한 번 실행되지 않음")
    finished = terminal[0]
    require(datetime.fromisoformat(finished["Time"]).utcoffset() is not None, "시험 결과 시각에 시간대가 없음")
    observations = [item["Output"].strip() for item in test if item["Action"] == "output" and item.get("OutputType") != "frame"]
    status, reason = {"pass": ("passed", None), "fail": ("failed", "시험 실패"), "skip": ("unrun", "시험 건너뜀")}[finished["Action"]]
    if status == "passed" and not run["passed"]:
        status, reason = "failed", "Go 패키지 통과 증거 누락"
    elif status == "passed" and not observations:
        status, reason = "failed", "직접 관측 출력 누락"
    result.update(status=status, finished_at=finished["Time"], observations=observations)
    return dict(result, reason=reason) if reason else result


def public(report):
    return {
        "candidate_sha": report["candidate_sha"], "release": report["release"], "ready": report["ready"],
        "advisories": [{
            "id": row["advisory_id"], "class": row["boundary"], "result": row["status"],
            "tests": [{"suite": case["suite"], "cell": case["cell"], "package": case["package"], "test": case["test"],
                       "result": case["result"]["status"]} for case in row["cases"]],
            "out_of_release": [{"suite": suite, "cell": cell} for suite, cell in row["out_of_release"]],
        } for row in report["advisories"]],
    }


def main(evidence, strict=False, release="v0.1"):
    require(re.fullmatch(r"v?\d+\.\d+", release), f"출시 버전 형식 오류 {release}")
    evidence.mkdir(parents=True, exist_ok=True)
    sha, dirty = candidate()
    inventory = read_inventory()
    case_file = DIRECTORY / "cases.json"
    registry = read_json(case_file)
    require(isinstance(registry, dict) and registry.keys() <= {row["advisory_id"] for row in inventory},
            "등록된 권고 ID가 원장에 없음")
    plans = []
    for row in inventory:
        required = required_bindings(row)
        current = {binding for binding in required if released(binding, release)}
        cases = {key: case for key, case in registered(row, registry.get(row["advisory_id"], [])).items() if key in current}
        plans.append((row, cases, current, sorted(required - current)))
    runs = execute(evidence, sha, [case for _, cases, _, _ in plans for case in cases.values()])
    head, changed = candidate()
    require(head == sha, "검사 중 후보 HEAD가 바뀜")
    dirty = dirty or changed
    missing, incomplete = [], []
    reasons = ["후보 작업 트리에 커밋되지 않은 변경이 있음"] if dirty else []
    for row, cases, current, later in plans:
        advisory = row["advisory_id"]
        outcomes = [dict(case, result=observe(case, runs[group(case)])) for _, case in sorted(cases.items())]
        unbound = sorted(current - cases.keys())
        failed = [f"{case['test']} {case['result']['reason']}" for case in outcomes if case["result"]["status"] != "passed"]
        if not cases:
            missing.append(advisory)
        if unbound or failed:
            incomplete.append(advisory)
            reasons.append(f"{advisory} " + ", ".join([f"미바인딩 {suite} {cell}" for suite, cell in unbound] + failed))
        row.update(cases=outcomes, unbound_cases=unbound, out_of_release=later, status="unverified" if unbound or failed else "passed")
    report = {
        "candidate_sha": sha, "dirty": dirty, "release": release, "inventory_sha256": INVENTORY_SHA,
        "registry_sha256": fingerprint(case_file),
        "candidate_digests": {" ".join([package, *tags]): run["candidate_digest"]
                              for (package, tags), run in sorted(runs.items()) if "candidate_digest" in run},
        "ready": not dirty and not incomplete, "reasons": reasons, "missing_tests": missing,
        "incomplete": incomplete, "advisories": inventory,
    }
    write_json(evidence / "rc-security.json", report)
    write_json(evidence / "rc-security-public.json", public(report))
    later = sum(len(row["out_of_release"]) for row in inventory)
    print(f"Critical 권고 {len(inventory)}건(출시 {release}), 개별 시험 미등록 {len(missing)}건, 증거 미완료 {len(incomplete)}건, "
          f"해당 출시 범위 밖 {LATER} {later}건(통과로 세지 않음)")
    if reasons:
        print("RC 원장 미준비 사유", *reasons, sep="\n")
    return int(strict and not report["ready"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("--strict", action="store_true")
    parser.add_argument("--release", default="v0.1")
    args = parser.parse_args()
    try:
        sys.exit(main(args.directory.resolve(), args.strict, args.release))
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, tarfile.TarError) as error:
        sys.exit(f"RC 원장 검사 실패 {error}")
