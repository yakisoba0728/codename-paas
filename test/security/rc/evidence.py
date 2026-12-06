"""Run the registered Critical advisory cases on an export of the candidate commit and join them with the inventory."""
import argparse
import csv
from datetime import datetime
import hashlib
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import time

DIRECTORY = Path(__file__).resolve().parent
REPO = DIRECTORY.parents[2]
LEDGER = "test/security/rc"
INVENTORY_SHA = "36ed680320d0fc1916f703340f3af52378b72d8f6c2d9da396bdf8da56f4694f"
MODULE = "github.com/codename-dev/codename"
BUILD_TAGS = {"deploy", "e2e", "integration"}
RUNTIME_BOUNDARIES = {
    "shared": {"D", "K Gateway"},
    "common": set(),
    "docker": {"D"},
    "k-gateway": {"K Gateway"},
}
# The common boundary's dispatch line carries what the test measured across the refusal, so that a bare sentence cannot
# stand in for it: the issued work counts unchanged, or, when a test drives the product executor, journal acceptance 0
# and runtime calls 0 next to the control's calls, or, for the agent's own upgrade, no start and the binary unchanged.
COMMON_DISPATCH = re.compile(
    r"runtime dispatch: (?:issued=([0-9]+(?:/[0-9]+)+)=\1|journal=0 adapter_calls=0 control_calls=[1-9][0-9]*"
    r"|started=0 binary=([0-9a-f]{64})=\2)(?: \S.*)?")
# The agent's own upgrade installs a release build of the candidate; a bundle built from another commit observes that
# commit, not the candidate, so the journey names the bundle's SOURCE_COMMIT and the ledger compares it with the HEAD.
RELEASE_BUNDLE = re.compile(r"release bundle: source=([0-9a-f]{40}|[0-9a-f]{64})(?: \S.*)?")
UPGRADE_DISPATCH = "runtime dispatch: started="
# The journey reads the candidate commit from this variable, which the ledger sets for every run.
CANDIDATE_ENV = "CODENAME_TEST_RC_CANDIDATE_SHA"
# A D effect carries the digests of the node state the test measured before and after the refusal.
D_EFFECT = re.compile(r"runtime effect D: state=([0-9a-f]{64})=\1(?: \S.*)?")
# D·K Gateway cells drive the product onto a disposable k3s Gateway profile and run inside it (06:789).
K_GATEWAY_PACKAGE = MODULE + "/test/integration/docker"
K_GATEWAY_LAB = ("test/integration/kubernetes/run.sh", "isolated", "gateway")
K_GATEWAY_SHARD = "k-gateway"
K_GATEWAY_TESTS = "TestGateway"
# Each top-level D·K Gateway test runs in its own profile so that one (package, tags) run stays within 10 minutes.
K_GATEWAY_BUDGET = "600s"
# A K Gateway effect names the product's control restart and the refusal, and shows the cluster objects and the issued
# work unchanged across it, so that a bare sentence cannot stand in for the observation.
K_GATEWAY_EFFECT = re.compile(
    r"runtime effect K Gateway: control=[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12} signed=[1-9][0-9]* "
    r"refused=E-[A-Z]+-[0-9]{3} cluster=([0-9a-f]{64})=\1 work=([0-9]+(?:/[0-9]+){3})=\2(?: \S.*)?")
# The edge agent's log spool cells run in the access lab, which owns Traefik, Pebble and the edge agent binary.
ACCESS_PACKAGE = MODULE + "/test/integration/routing"
ACCESS_LAB = ("timeout", "--signal=TERM", "--kill-after=20s", "600s", "deploy/lab/access/run.sh")
ACCESS_SHARD = "access-lab"
PRIVATE_ARTIFACT = {"package": MODULE + "/test/integration/postgres",
                    "test": "TestPostgresSupplyREST/PrivateArtifact", "tags": ["integration"]}
# Public releases of final/06-quality-release.md §1.5; the ledger starts at Alpha v0.1 (06:723).
RELEASES = ("v0.1", "v0.2", "v0.3", "v0.4", "v0.5", "v0.6", "v0.7", "v0.8", "1.0")
# The candidate declares its release in this file; the test-change gate protects it.
RELEASE_FILE = "RELEASE"
REGULAR = ("100644", "100755")
SECURITY_GATE = ("scripts/ci/check", "sec")
# Logs are moved into place before the reports that reference them and removed after them.
OUTPUTS = ("rc-go-test", "rc-security-gate.log", "rc-security.json", "rc-security-public.json")
LATER = "후속 버전(미출시) 셀"
# The groups run in lanes: each lane runs its groups one after another, and the lanes run side by side. A group that
# owns a disposable k3s profile runs in the k3s chain, which one lane runs in order, so that at most one profile
# cluster of the cells exists at a time. The judgement reads every group's events after all lanes end, so the lane
# count changes when a group runs, never what the report says about it.
LANES_ENV = "CODENAME_TEST_RC_LANES"
DEFAULT_LANES = 3
MAX_LANES = 8
K3S_CHAIN = "k3s"
GATEWAY_LAB = "k-gateway"
RUN_ID_ENV = "CODENAME_INTEGRATION_RUN_ID"
# Seconds each group took in the serial run of b3f8666f (2,833 s), including its build and profile setup; the plan
# only uses them to balance the lanes. A group missing here counts as a short one.
COSTS = {
    "test.e2e+integration+TestBuilderAdvisories": 485,
    "test.e2e+integration+TestRuntimeAdvisories": 481,
    GATEWAY_LAB: 335,
    "test.integration.docker+integration+k-gateway+TestGatewayHostAdvisories": 330,
    "test.integration.docker+integration+k-gateway+TestGatewayRouteAdvisories": 290,
    "test.integration.docker+integration+k-gateway+TestGatewayReleaseAdvisories": 255,
    "test.e2e+deploy+integration": 194,
    "test.e2e+e2e+integration": 182,
    "test.integration.routing+integration+access-lab": 125,
    "test.integration.agentupgrade+integration": 70,
    "test.integration.docker+integration": 25,
    "test.integration.postgres+integration": 15,
}
SHORT = 5
# Docker networks from the predefined pools that a group holds at once, for the preflight: DinD makes one per node, the
# PostgreSQL failover and the edge and spool labs one each, a k3s profile one. Groups under test/ not listed here count
# as UNLISTED_NETWORKS; other packages run no Docker. The e2e labs take /29s of their own range, not of the pools.
NETWORKS = {
    "test.e2e+deploy+integration": 3,
    "test.e2e+e2e+integration": 0,
    "test.e2e+integration+TestBuilderAdvisories": 3,
    "test.e2e+integration+TestRuntimeAdvisories": 3,
    "test.integration.agentupgrade+integration": 0,
    "test.integration.docker+integration": 4,
    "test.integration.postgres+integration": 0,
    "test.integration.routing+integration+access-lab": 4,
    GATEWAY_LAB: 1,
}
K3S_PROFILE_NETWORKS = 7
UNLISTED_NETWORKS = 4
# Docker's predefined local address pools when the daemon sets none (172.17-31.0.0/16, 192.168.0.0/16 in /20).
DOCKER_POOLS = [{"Base": f"172.{octet}.0.0/16", "Size": 16} for octet in range(17, 32)] + [
    {"Base": "192.168.0.0/16", "Size": 20}]
GIB = 1 << 30
# Free space the run needs: the export, the test binaries and the profile copies under the temporary directory (about
# 1 GiB at three lanes), and the DinD, k3s and fixture images and layers under Docker's root.
MIN_FREE_TEMP = 4 * GIB
MIN_FREE_DOCKER = 10 * GIB


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def git(*args):
    return subprocess.check_output(["git", "-C", REPO, *args], text=True).strip()


def candidate():
    return git("rev-parse", "HEAD"), bool(git("status", "--porcelain"))


def tree(sha, *paths, directories=False):
    """Return path: (mode, type, object id) of the candidate commit's entries at or under paths, or of all of them."""
    options = ["-r", "-t"] if directories else ["-r"]
    listing = subprocess.run(["git", "-C", REPO, "ls-tree", *options, "-z", "--full-tree", sha, "--", *paths],
                             capture_output=True, check=True).stdout
    entries = {}
    for entry in listing.split(b"\0")[:-1]:
        meta, path = entry.split(b"\t", 1)
        entries[os.fsdecode(path)] = tuple(meta.decode().split())
    return entries


def committed(sha):
    """Return path: object id of the ledger files and RELEASE in the candidate commit.

    The ledger reads its inputs from the commit, never from the working tree, and only as regular files (mode 100644),
    so that no symlink moves an input outside the paths the test-change gate protects."""
    entries = tree(sha, LEDGER, RELEASE_FILE)
    for path, (mode, kind, _) in sorted(entries.items()):
        require((mode, kind) == ("100644", "blob"), f"후보 커밋의 원장 입력이 일반 파일이 아님 {path}")
    return {path: oid for path, (_, _, oid) in entries.items()}


def blob(files, path, reason):
    require(path in files, reason)
    return subprocess.run(["git", "-C", REPO, "cat-file", "blob", files[path]], capture_output=True, check=True).stdout


def candidate_release(files):
    """Return the release declared by the candidate commit's RELEASE file: one 06 §1.5 version on one line."""
    reason = f"후보 커밋의 출시 버전 파일 {RELEASE_FILE} 오류"
    declared = blob(files, RELEASE_FILE, reason).decode("utf-8", "replace").removesuffix("\n")
    require(declared in RELEASES, reason)
    return declared


def write_json(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def fingerprint(path):
    return digest(path.read_bytes())


def read_tsv(data):
    return list(csv.DictReader(io.StringIO(data.decode("utf-8"), newline=""), delimiter="\t"))


def read_inventory(data):
    require(digest(data) == INVENTORY_SHA, "Critical 권고 인벤토리 SHA-256 불일치")
    rows = read_tsv(data)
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


def applies(suite, surface):
    """Whether a linked suite verifies its advisory at a cell surface, by the rules in test/security/README.md."""
    if suite.startswith("UI-"):
        return surface in ("CP", "웹")  # 06 §11.1: web rendering, and CLI·API·MCP entry points at CP
    if suite == "E2E-07":
        return surface == "프리뷰"  # 06 §6.1: preview isolation, first RC v0.4
    if suite.startswith("UP-"):
        return surface in ("CP", "런타임")  # 06 §7.2: product release artifacts
    if suite == "E2E-01" and surface in ("초대", "OIDC"):
        return False  # 06 §5.2 SEC-REQ-014: E2E-25 verifies invitations and OIDC
    if suite.startswith("CT-") and surface == "웹":
        return False  # 06 §2.2: CT suites are runtime and CP contracts
    return (suite, surface) not in (("CT-VOL-01", "Ingress"), ("CT-EDGE-01", "볼륨"))  # 06 §2.2


def read_assignment(inventory, data):
    """Return each advisory's (suite, cell) bindings from cells.tsv after matching its linked suites, cells and rules."""
    assigned = {}
    for row in read_tsv(data):
        key = (row["advisory_id"], row["cell"])
        require(all(row.values()) and key not in assigned and all(row["suites"].split("·")), f"셀 시험군 배정 오류 {key}")
        assigned[key] = row["suites"].split("·")
    bindings = {}
    for row in inventory:
        scope = cells(row["required_cells"])
        pairs = {(suite, cell) for cell in scope for suite in assigned.pop((row["advisory_id"], cell), [])}
        require({cell for _, cell in pairs} == set(scope) and {suite for suite, _ in pairs} == set(row["suites"].split("·")),
                f"원장의 연결 시험군·필수 셀과 다른 셀 배정 {row['advisory_id']}")
        for cell in scope:
            expected = {suite for suite in row["suites"].split("·") if applies(suite, cell.split(" ", 1)[1])}
            require({suite for suite, at in pairs if at == cell} == expected, f"배정 규칙과 다른 셀 배정 {row['advisory_id']} {cell}")
        bindings[row["advisory_id"]] = pairs
    require(not assigned, f"원장에 없는 셀 배정 {sorted(assigned)}")
    return bindings


def released(binding, release):
    return version(binding[1].split(" ", 1)[0]) <= version(release)


def required(bindings, release):
    """Split bindings into the release's required set and later cells. A release without required tests cannot pass."""
    split = {advisory: ({binding for binding in pairs if released(binding, release)},
                        sorted(binding for binding in pairs if not released(binding, release)))
             for advisory, pairs in bindings.items()}
    require(any(current for current, _ in split.values()), f"출시 {release}의 필수 시험 0건")
    return split


def registered(row, candidate, bindings):
    advisory = row["advisory_id"]
    require(isinstance(candidate, list), "시험 등록은 배열이어야 함")
    indexed = {}
    for case in candidate:
        key = (case["suite"], case["cell"])
        require(key in bindings and key not in indexed, f"잘못된 시험 등록 {advisory} {key}")
        require(case["required_scope"] == row["required_cells"], f"설계의 필수 범위 불일치 {advisory} {key}")
        require(re.fullmatch(rf"{re.escape(MODULE)}(?:/[\w-][\w.-]*)+", case["package"], re.ASCII),
                f"Go 패키지 경로 오류 {advisory} {key}")
        require(re.fullmatch(r"Test\w*(?:/[^/\s]+)+", case["test"]) and advisory in case["test"].split("/")[1:],
                f"권고 ID를 하위 시험 이름에 둔 Go 시험이 아님 {advisory} {key}")
        tags = case.get("tags", [])
        require(isinstance(tags, list) and tags == sorted(set(tags)) and set(tags) <= BUILD_TAGS,
                f"허용하지 않은 빌드 태그 {advisory} {key}")
        boundary = case.get("runtime_boundary")
        require(boundary in RUNTIME_BOUNDARIES if runtime_cell(case) else boundary is None,
                f"실행 경계 분류 오류 {advisory} {key}")
        require("partial" not in case or isinstance(case["partial"], str) and case["partial"].strip(),
                f"부분 관측 사유 오류 {advisory} {key}")
        # A cell may record its classification, assertions and anchors (D-066 E 질의 3); each must say something.
        for note in ("classification", "anchors"):
            require(note not in case or isinstance(case[note], str) and case[note].strip(),
                    f"분류 기록 오류 {advisory} {key} {note}")
        require("assertions" not in case or isinstance(case["assertions"], list) and case["assertions"] and
                all(isinstance(item, str) and item.strip() for item in case["assertions"]),
                f"단언 목록 오류 {advisory} {key}")
        indexed[key] = case
    return indexed


def group(case):
    package, tags = case["package"], tuple(case.get("tags", []))
    top = case["test"].split("/", 1)[0]
    # The profile runs the K Gateway boundaries and every TestGateway* test, including cells that the CP case
    # reclassified to the common boundary but that still observe the K placement (06:789 다음 줄).
    if package == K_GATEWAY_PACKAGE and (case.get("runtime_boundary") in ("shared", "k-gateway") or top.startswith(K_GATEWAY_TESTS)):
        return package, tags, K_GATEWAY_SHARD + "+" + top
    if package == ACCESS_PACKAGE:
        return package, tags, ACCESS_SHARD
    # The enrolled builder and backup journeys exceed the package budget when run together.
    shard = case["test"].split("/", 1)[0] if package == MODULE + "/test/e2e" and tags == ("integration",) else ""
    return package, tags, shard


def go(arguments, directory, **options):
    environment = dict(os.environ, GOWORK="off", GOTOOLCHAIN="local")
    return subprocess.run(["go", *arguments], cwd=directory, env=environment, check=False, **options)


def registered_sources(sha, packages):
    """Require the registered test packages to hold only regular files in the candidate commit, so that no symlink moves
    a registered test or its test data to a path the test-change gate does not inspect as one."""
    if not packages:
        return
    entries = tree(sha, directories=True)
    for package in packages:
        for directory in (*reversed(Path(package).parents), Path(package)):
            if directory == Path("."):
                continue
            path = directory.as_posix()
            require(path in entries, f"등록 시험 패키지 경로 없음 {path}")
            require(entries[path][:2] == ("040000", "tree"), f"등록 시험 패키지에 일반 파일이 아닌 항목 {path}")
        has_test = False
        for path, (mode, kind, _) in entries.items():
            if not path.startswith(package + "/") or kind == "tree":
                continue
            require(kind == "blob" and mode in REGULAR, f"등록 시험 패키지에 일반 파일이 아닌 항목 {path}")
            relative = path.removeprefix(package + "/")
            has_test |= "/" not in relative and relative.endswith("_test.go")
        require(has_test, f"등록 시험 소스 없음 {package}")


def export(sha, destination):
    """Extract the candidate commit and require the export to be exactly its tree.

    Git attributes can omit or substitute files during archive export. Require the ledger to build and run the
    actual candidate blobs even when attributes have been reviewed or configured outside the commit."""
    with subprocess.Popen(["git", "-C", REPO, "archive", "--format=tar", sha], stdout=subprocess.PIPE) as archive:
        with tarfile.open(fileobj=archive.stdout, mode="r|") as tar:
            tar.extractall(destination, filter="data")
    require(archive.returncode == 0, "후보 커밋 내보내기 실패")
    entries, exported = tree(sha), set()
    for directory, folders, files in os.walk(destination):
        for name in folders + files:
            path = Path(directory, name)
            if path.is_symlink() or path.is_file():
                exported.add(path.relative_to(destination).as_posix())
    differ = exported.symmetric_difference(entries)
    differ |= {path for path in exported & entries.keys() if not same(destination / path, *entries[path])}
    require(not differ, f"후보 커밋과 다른 내보내기 {', '.join(sorted(differ))}")


def same(path, mode, kind, oid):
    """Whether an exported path holds the candidate commit's blob, compared by its git object id."""
    if kind != "blob" or path.is_symlink() != (mode == "120000"):
        return False
    data = os.fsencode(os.readlink(path)) if path.is_symlink() else path.read_bytes()
    return hashlib.new("sha1" if len(oid) == 40 else "sha256", b"blob %d\0" % len(data) + data).hexdigest() == oid


def stem(package, tags, shard):
    """Return the name of a group's event log, which also names its job in the lanes."""
    name = package.removeprefix(MODULE + "/").replace("/", ".") + "".join(f"+{tag}" for tag in tags)
    return f"{name}{'+' + shard if shard else ''}"


def k3s_group(shard):
    return shard.startswith(K_GATEWAY_SHARD + "+") and os.getenv("CODENAME_TEST_RC_K3S") == "1"


def lane_count(value=None):
    """Return the lane count from the argument, else from CODENAME_TEST_RC_LANES, else the default."""
    value = os.getenv(LANES_ENV, "") if value is None else value
    if value in ("", None):
        return DEFAULT_LANES
    require(re.fullmatch(r"[1-9][0-9]*", str(value)) and int(value) <= MAX_LANES,
            f"레인 수는 1~{MAX_LANES}의 정수여야 함: {value}")
    return int(value)


def plan(jobs, lanes):
    """Assign (name, chain) jobs to lanes. A chain's jobs stay in one lane in their given order; chains go, longest
    first, to the lane with the least estimated work, and ties go to the lower lane, so that the plan is stable."""
    chains = {}
    for name, chain in jobs:
        chains.setdefault(chain, []).append(name)
    loads, assigned = [0] * lanes, [[] for _ in range(lanes)]
    for chain, names in sorted(chains.items(), key=lambda item: (-sum(COSTS.get(name, SHORT) for name in item[1]), item[0])):
        lane = min(range(lanes), key=lambda index: (loads[index], index))
        assigned[lane].extend(names)
        loads[lane] += sum(COSTS.get(name, SHORT) for name in names)
    return [lane for lane in assigned if lane]


def run_lanes(lanes, functions, early=()):
    """Run each lane's jobs in order while the lanes and the early jobs run side by side; return each job's result.

    Every job runs to its end even when another one raised, so that no lab is left behind by an early return; the
    first error is raised after all of them ended."""
    results, errors = {}, []

    def work(index, names):
        for name in names:
            started = time.monotonic()
            try:
                results[name] = functions[name]()
            except BaseException as error:  # noqa: BLE001 - reraised after the other lanes ended
                errors.append(error)
            print(f"RC 원장 레인 {index} {name} {time.monotonic() - started:.0f}초", file=sys.stderr, flush=True)

    threads = [threading.Thread(target=work, args=(f"앞당김 {index}", [name]), daemon=True)
               for index, name in enumerate(early)]
    threads += [threading.Thread(target=work, args=(index, names), daemon=True) for index, names in enumerate(lanes)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    if errors:
        raise errors[0]
    return results


def execute(source, scratch, staging, cases, lanes=DEFAULT_LANES):
    """Run every group of the cases, the K Gateway lab and the security gate in lanes; return the group runs, the lab
    result (None when the k3s cells are off) and the security gate result."""
    logs = staging / "rc-go-test"
    logs.mkdir()
    tests = {}
    for case in cases:
        tests.setdefault(group(case), set()).add(case["test"].split("/", 1)[0])
    probe = go(["env", "GOVERSION", "GOOS", "GOARCH"], REPO, capture_output=True, text=True)
    require(probe.returncode == 0, "Go 도구 정보를 읽지 못함")
    toolchain = dict(zip(("go", "os", "arch"), probe.stdout.split()))
    binaries, building, guard = {}, {}, threading.Lock()

    def build(package, tags):
        """Build a (package, tags) test binary once; groups that share it wait for the first build."""
        key = package, tags
        with guard:
            lock = building.setdefault(key, threading.Lock())
        with lock:
            if key not in binaries:
                name = stem(package, tags, "")
                path = scratch / f"{name}.test"
                built = go(["test", "-c", "-trimpath", "-mod=readonly", f"-tags={','.join(tags)}", "-o", str(path), package],
                           source, capture_output=True, text=True)
                binaries[key] = path if not built.returncode and path.is_file() else None
                if binaries[key] is None:
                    sys.stderr.write(built.stderr)
            return binaries[key]

    def run_group(package, tags, shard, names):
        binary = build(package, tags)
        log = logs / f"{stem(package, tags, shard)}.json"
        run = {"environment": dict(toolchain, tags=list(tags))}
        if binary is None:
            return dict(run, failure="후보 커밋의 시험 바이너리 빌드 실패")
        if k3s_group(shard):
            status = gateway_cells(source, scratch / shard, binary, package, names, log)
            if status:
                run["failure"] = f"일회용 K Gateway 프로필 실패(종료 코드 {status})"
        elif shard == ACCESS_SHARD:
            status = access_cells(source, binary, package, names, log)
            if status:
                run["failure"] = f"접근 실험실 실패(종료 코드 {status})"
        else:
            with log.open("wb") as output:
                go(["tool", "test2json", "-t", "-p", package, str(binary), "-test.v=test2json", "-test.paniconexit0",
                    "-test.timeout=10m0s", f"-test.run=^({'|'.join(sorted(names))})$"],
                   source / package.removeprefix(MODULE + "/"), stdout=output)
        events = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
        return dict(run, candidate_digest=f"sha256:{fingerprint(binary)}", events=events,
                    log=f"{logs.name}/{log.name}", log_sha256=fingerprint(log),
                    passed=any(item["Action"] == "pass" and "Test" not in item for item in events))

    jobs, functions, keys = [], {}, {}
    for (package, tags, shard), names in sorted(tests.items()):
        name = stem(package, tags, shard)
        jobs.append((name, K3S_CHAIN if k3s_group(shard) else name))
        functions[name] = lambda package=package, tags=tags, shard=shard, names=names: run_group(package, tags, shard, names)
        keys[name] = package, tags, shard
    lab = os.getenv("CODENAME_TEST_RC_K3S") == "1"
    if lab:
        # The lab owns its own disposable cluster, so that it may run beside the cells' profiles.
        jobs.append((GATEWAY_LAB, GATEWAY_LAB))
        functions[GATEWAY_LAB] = lambda: gateway_lab(source, staging)
    functions["security-gate"] = lambda: security_gate(source, staging)
    lanes = plan(jobs, lanes)
    preflight(keys.values(), lab, lanes, scratch)
    for index, names in enumerate(lanes):
        print(f"RC 원장 레인 {index} 계획: {' → '.join(names)}", file=sys.stderr, flush=True)
    results = run_lanes(lanes, functions, early=("security-gate",))
    runs = {keys[name]: results[name] for name in keys}
    return runs, results.get(GATEWAY_LAB), results["security-gate"]


def docker(*args):
    result = subprocess.run(["docker", *args], capture_output=True, text=True, check=False)
    require(result.returncode == 0, f"사전 점검: docker {args[0]} 실패 {result.stderr.strip()}")
    return result.stdout


def free_pools(pools, used):
    """Return the predefined subnets that no Docker network or host route overlaps."""
    candidates = [subnet for pool in pools
                  for subnet in ipaddress.ip_network(pool["Base"]).subnets(new_prefix=int(pool["Size"]))]
    return [subnet for subnet in candidates if not any(subnet.overlaps(other) for other in used)]


def used_subnets():
    """Return the IPv4 subnets of every Docker network and every host route other than the default one."""
    subnets = []
    for network in docker("network", "ls", "-q").split():
        # Other runs on the host remove their networks at any time; a network gone since the listing holds no subnet.
        inspected = subprocess.run(["docker", "network", "inspect", "--format",
                                    "{{range .IPAM.Config}}{{.Subnet}} {{end}}", network],
                                   capture_output=True, text=True, check=False)
        subnets += inspected.stdout.split() if inspected.returncode == 0 else []
    if shutil.which("ip"):
        routes = subprocess.run(["ip", "-4", "route", "show"], capture_output=True, text=True, check=False).stdout
        subnets += [line.split(" ", 1)[0] for line in routes.splitlines() if not line.startswith("default")]
    used = set()
    for subnet in subnets:
        try:
            network = ipaddress.ip_network(subnet, strict=False)
        except ValueError:
            continue
        if network.version == 4:
            used.add(network)
    return used


def network_need(groups, lab, lanes):
    """Return the networks the lanes may hold at once: each lane's largest group (the security gate holds none)."""
    need = {GATEWAY_LAB: NETWORKS[GATEWAY_LAB]} if lab else {}
    for package, tags, shard in groups:
        name = stem(package, tags, shard)
        unlisted = UNLISTED_NETWORKS if package.startswith(MODULE + "/test/") else 0
        need[name] = K3S_PROFILE_NETWORKS if k3s_group(shard) else NETWORKS.get(name, unlisted)
    return sum(max(need.get(name, 0) for name in lane) for lane in lanes)


def preflight(groups, lab, lanes, scratch):
    """Stop before the first build when Docker lacks the address pools or the disk the lanes need at once."""
    groups = list(groups)
    networks = network_need(groups, lab, lanes)
    if not networks:
        return
    pools = json.loads(docker("info", "--format", "{{json .DefaultAddressPools}}"))
    root = json.loads(docker("info", "--format", "{{json .DockerRootDir}}"))
    free = free_pools(pools or DOCKER_POOLS, used_subnets())
    require(len(free) >= networks,
            f"사전 점검 실패: Docker 주소 풀 여유 {len(free)}개, 레인 {len(lanes)}개에 필요한 망 {networks}개. "
            f"남은 시험 망을 정리하거나 default-address-pools를 넓히거나 --lanes를 줄이세요")
    for path, minimum, label in ((scratch, MIN_FREE_TEMP, "임시 디렉터리"), (Path(root), MIN_FREE_DOCKER, "Docker 루트")):
        try:
            available = shutil.disk_usage(path).free
        except OSError as error:
            raise ValueError(f"사전 점검 실패: {label} {path} 여유 공간을 읽지 못함 {error}") from error
        require(available >= minimum, f"사전 점검 실패: {label} {path} 여유 {available // GIB}GiB, 필요 {minimum // GIB}GiB")
    print(f"RC 원장 사전 점검: 주소 풀 여유 {len(free)}개(필요 {networks}개), 레인 {len(lanes)}개", file=sys.stderr, flush=True)


def gateway_cells(source, scratch, binary, package, names, log):
    """Run the candidate's D·K Gateway cells inside the disposable k3s Gateway profile, which owns the cluster.

    The profile runs the prebuilt binary under test2json; the profile budget bounds it. Its own output stays next to
    the event log; only the package's test2json events become the run's record."""
    prebuilt = scratch
    prebuilt.mkdir(exist_ok=True)
    shutil.copyfile(binary, prebuilt / (package.rsplit("/", 1)[1] + ".test"))
    (prebuilt / (package.rsplit("/", 1)[1] + ".test")).chmod(0o755)
    # The profile's namespace smoke test runs from the same directory before the cells.
    smoke = go(["test", "-c", "-trimpath", "-mod=readonly", "-tags=integration", "-o", str(prebuilt / "testkit.test"),
                MODULE + "/internal/testkit"], source, capture_output=True, text=True)
    if smoke.returncode:
        sys.stderr.write(smoke.stderr)
        return smoke.returncode
    environment = dict(os.environ, GOWORK="off", GOTOOLCHAIN="local", CODENAME_TEST_K3S_PRODUCT="1",
                       R3B_PREBUILT_TEST_DIR=str(prebuilt), R3B_TEST_RUN=f"^({'|'.join(sorted(names))})$",
                       R3B_PROFILE_BUDGET=K_GATEWAY_BUDGET)
    return lab_events(K_GATEWAY_LAB, source, environment, package, log)


def access_cells(source, binary, package, names, log):
    """Run the candidate's routing cells inside the access lab (deploy/lab/access/run.sh), which starts Traefik, Pebble
    and the edge agent it builds from the candidate. The lab runs the prebuilt binary under test2json within the
    (package, tags) budget of 06:789."""
    environment = dict(os.environ, GOWORK="off", GOTOOLCHAIN="local", CN_R5B_PREBUILT_TEST=str(binary))
    command = (*ACCESS_LAB, f"-test.run=^({'|'.join(sorted(names))})$")
    return lab_events(command, source, environment, package, log)


def lab_events(command, source, environment, package, log):
    """Run a lab script; its own output stays next to the event log and only the package's test2json events become
    the run's record."""
    profile = log.with_suffix(".log")
    with profile.open("wb") as output:
        status = subprocess.run(command, cwd=source, env=environment, stdout=output, stderr=subprocess.STDOUT,
                                check=False).returncode
    with log.open("w", encoding="utf-8") as output:
        for line in profile.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                event = json.loads(line) if line.startswith("{") else None
            except ValueError:
                event = None
            if isinstance(event, dict) and event.get("Package") == package:
                output.write(json.dumps(event, ensure_ascii=False) + "\n")
    return status


def security_gate(source, staging):
    """Run the candidate's required security gate (06 §3.1, D-066 9) on the exported commit."""
    log = staging / "rc-security-gate.log"
    with log.open("wb") as output:
        status = subprocess.run([source / SECURITY_GATE[0], *SECURITY_GATE[1:]], cwd=source, stdout=output,
                                stderr=subprocess.STDOUT, check=False).returncode
    return {"command": " ".join(SECURITY_GATE), "exit_code": status, "log": log.name, "log_sha256": fingerprint(log)}


def gateway_lab(source, staging):
    command = ["test/integration/kubernetes/run.sh", "isolated", "gateway"]
    log = staging / "rc-go-test" / f"{GATEWAY_LAB}.log"
    environment = dict(os.environ)
    if environment.get(RUN_ID_ENV):
        # The profiles of the cells name their cluster after the run ID; the lab may run beside one of them.
        environment[RUN_ID_ENV] = environment[RUN_ID_ENV][:13] + "lab"
    with log.open("wb") as output:
        status = subprocess.run(command, cwd=source, env=environment, stdout=output, stderr=subprocess.STDOUT,
                                check=False).returncode
    return {"command": " ".join(command), "exit_code": status, "log": f"{log.parent.name}/{log.name}",
            "log_sha256": fingerprint(log)}


def runtime_cell(case):
    return case.get("cell", "").endswith(" 런타임")


def runtime_gap(case, tags, observations, candidate=None):
    if "integration" not in tags:
        return "런타임 셀의 integration 실행 증거 누락"
    boundary = case["runtime_boundary"]
    if "e2e" in tags and boundary != "common":
        return "CP 태그로 실행한 시험은 공통 경계에만 적용"
    messages = {re.sub(r"^[^:]+:[0-9]+: ", "", line) for line in observations}
    runtimes = {"D"} if any(D_EFFECT.fullmatch(message) for message in messages) else set()
    if any(K_GATEWAY_EFFECT.fullmatch(message) for message in messages):
        runtimes.add("K Gateway")
    sources = {match.group(1) for message in messages if (match := RELEASE_BUNDLE.fullmatch(message))}
    if (sources or any(message.startswith(UPGRADE_DISPATCH) for message in messages)) and sources != {candidate}:
        return "출시 번들의 SOURCE_COMMIT이 후보 SHA와 다르거나 누락됨"
    if boundary == "common":
        if not runtimes or not any(COMMON_DISPATCH.fullmatch(message) for message in messages):
            return "공통 경계의 실제 런타임 관측·발급 0·어댑터 호출 0 증거 누락"
    elif missing := RUNTIME_BOUNDARIES[boundary] - runtimes:
        return f"실제 런타임 효과 누락: {', '.join(sorted(missing))}"
    return None


def observe(case, run, candidate=None):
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
    elif status == "passed":
        tags = run["environment"]["tags"]
        if tags != case.get("tags", []):
            status, reason = "partial", "등록과 실행의 태그 불일치"
        elif runtime_cell(case) and (gap := runtime_gap(case, tags, observations, candidate)):
            status, reason = "partial", gap
    if status in ("passed", "partial") and "partial" in case:
        status, reason = "partial", f"부분 관측: {case['partial']}"
    result.update(status=status, finished_at=finished["Time"], observations=observations)
    return dict(result, reason=reason) if reason else result


def public(report):
    return {
        "candidate_sha": report["candidate_sha"], "release": report["release"],
        "candidate_release": report["candidate_release"], "ready": report["ready"],
        "advisories": [{
            "id": row["advisory_id"], "class": row["boundary"], "result": row["status"],
            "tests": [{"suite": case["suite"], "cell": case["cell"], "package": case["package"], "test": case["test"],
                       "result": case["result"]["status"]} for case in row["cases"]],
            "out_of_release": [{"suite": suite, "cell": cell} for suite, cell in row["out_of_release"]],
        } for row in report["advisories"]],
    }


def clear(evidence):
    """Remove the previous run's results, reports first, so that a failed run leaves none behind."""
    for name in reversed(OUTPUTS):
        path = evidence / name
        if path.is_dir() and not path.is_symlink():
            shutil.rmtree(path)
        elif path.exists() or path.is_symlink():
            path.unlink()


def main(evidence, strict=False, release=None, lanes=None):
    evidence.mkdir(parents=True, exist_ok=True)
    clear(evidence)
    require(release is None or release in RELEASES, f"지원하지 않는 출시 버전 {release}")
    lanes = lane_count(lanes)
    sha, dirty = candidate()
    os.environ[CANDIDATE_ENV] = sha
    files = committed(sha)
    declared = candidate_release(files)
    release = release or declared
    require(version(release) >= version(declared), f"지정한 출시 버전 {release}이 후보 출시 버전 {declared}보다 낮음")
    inputs = {name: blob(files, f"{LEDGER}/{name}", f"후보 커밋의 원장 입력 없음 {LEDGER}/{name}")
              for name in ("advisories.tsv", "cells.tsv", "cases.json")}
    inventory = read_inventory(inputs["advisories.tsv"])
    bindings = read_assignment(inventory, inputs["cells.tsv"])
    split = required(bindings, release)
    registry = json.loads(inputs["cases.json"])
    require(isinstance(registry, dict) and registry.keys() <= bindings.keys(), "등록된 권고 ID가 원장에 없음")
    plans = []
    for row in inventory:
        current, later = split[row["advisory_id"]]
        cases = registered(row, registry.get(row["advisory_id"], []), bindings[row["advisory_id"]])
        plans.append((row, {key: case for key, case in cases.items() if key in current}, current, later))
    registered_sources(sha, sorted({case["package"].removeprefix(MODULE + "/")
                                    for _, cases, _, _ in plans for case in cases.values()}))
    with tempfile.TemporaryDirectory(prefix="rc-ledger.") as scratch, \
            tempfile.TemporaryDirectory(prefix=".rc-ledger.", dir=evidence) as staging:
        scratch, staging = Path(scratch), Path(staging)
        source = scratch / "source"
        export(sha, source)
        selected = [case for _, cases, _, _ in plans for case in cases.values()]
        private_required = os.getenv("CODENAME_TEST_PRIVATE_REGISTRY") == "1"
        if private_required:
            selected.append(PRIVATE_ARTIFACT)
        runs, gateway, gate = execute(source, scratch, staging, selected, lanes)
        private = observe(PRIVATE_ARTIFACT, runs[group(PRIVATE_ARTIFACT)], sha) if private_required else None
        head, changed = candidate()
        require(head == sha, "검사 중 후보 HEAD가 바뀜")
        dirty = dirty or changed
        missing, incomplete, partial = [], [], 0
        reasons = ["후보 작업 트리에 커밋되지 않은 변경이 있음"] if dirty else []
        if private and private["status"] != "passed":
            reasons.append(f"PrivateArtifact {private['reason']}")
        if gateway and gateway["exit_code"]:
            reasons.append(f"일회용 K Gateway 시험 실패(종료 코드 {gateway['exit_code']})")
        if gate["exit_code"]:
            reasons.append(f"필수 보안 게이트 실패({gate['command']} 종료 코드 {gate['exit_code']})")
        for row, cases, current, later in plans:
            advisory = row["advisory_id"]
            outcomes = [dict(case, result=observe(case, runs[group(case)], sha)) for _, case in sorted(cases.items())]
            unbound = sorted(current - cases.keys())
            failed = [f"{case['test']} {case['result']['reason']}" for case in outcomes if case["result"]["status"] != "passed"]
            partial += sum(case["result"]["status"] == "partial" for case in outcomes)
            if not cases:
                missing.append(advisory)
            if unbound or failed:
                incomplete.append(advisory)
                reasons.append(f"{advisory} " + ", ".join([f"미바인딩 {suite} {cell}" for suite, cell in unbound] + failed))
            row.update(cases=outcomes, unbound_cases=unbound, out_of_release=later,
                       status="unverified" if unbound or failed else "passed")
        report = {
            "candidate_sha": sha, "dirty": dirty, "release": release, "candidate_release": declared,
            "inventory_sha256": INVENTORY_SHA,
            "assignment_sha256": digest(inputs["cells.tsv"]), "registry_sha256": digest(inputs["cases.json"]),
            "security_gate": gate,
            "candidate_digests": {" ".join([package, *tags]): run["candidate_digest"]
                                  for (package, tags, _), run in sorted(runs.items()) if "candidate_digest" in run},
            "ready": not reasons, "reasons": reasons, "missing_tests": missing,
            "incomplete": incomplete, "advisories": inventory,
        }
        if private_required:
            report["private_artifact"] = private
        if gateway is not None:
            report["k_gateway_lab"] = gateway
        write_json(staging / "rc-security.json", report)
        write_json(staging / "rc-security-public.json", public(report))
        for name in OUTPUTS:
            (staging / name).rename(evidence / name)
    later = sum(len(row["out_of_release"]) for row in inventory)
    cells = [case for row in inventory for case in row["cases"]]
    passed = sum(case["result"]["status"] == "passed" for case in cells)
    required_cells = len(cells) + sum(len(row["unbound_cases"]) for row in inventory)
    advisories_passed = sum(row["status"] == "passed" for row in inventory)
    print(f"RC 원장 ready={report['ready']}, 셀 {passed}/{required_cells}, 권고 {advisories_passed}/{len(inventory)}")
    print(f"Critical 권고 {len(inventory)}건(출시 {release}, 후보 {RELEASE_FILE} {declared}), "
          f"개별 시험 미등록 {len(missing)}건, 증거 미완료 {len(incomplete)}건, "
          f"부분 관측 시험 {partial}건, 해당 출시 범위 밖 {LATER} {later}건(둘 다 통과로 세지 않음)")
    if reasons:
        print("RC 원장 미준비 사유", *reasons, sep="\n")
    return int(strict and not report["ready"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("--strict", action="store_true")
    parser.add_argument("--release", help="judge at a release not lower than the candidate's RELEASE file")
    parser.add_argument("--lanes", help=f"lanes that run the groups side by side (default ${LANES_ENV} or {DEFAULT_LANES})")
    args = parser.parse_args()
    try:
        sys.exit(main(args.directory.resolve(), args.strict, args.release, args.lanes))
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, tarfile.TarError) as error:
        sys.exit(f"RC 원장 검사 실패 {error}")
