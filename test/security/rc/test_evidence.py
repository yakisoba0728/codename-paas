"""Run the RC ledger checker against disposable candidate repositories and forged records."""

import contextlib
import csv
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

sys.dont_write_bytecode = True
DIRECTORY = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("evidence", DIRECTORY / "evidence.py")
evidence = importlib.util.module_from_spec(spec)
spec.loader.exec_module(evidence)

PACKAGE = evidence.MODULE + "/internal/fixture"
UNRUN = "후보 커밋에서 등록한 시험이 한 번 실행되지 않음"
GATE = '#!/bin/sh\necho "fixture security gate $*"\nexit {}\n'
NOT_REGULAR = "후보 커밋의 원장 입력이 일반 파일이 아님"


def table(name):
    """Read a ledger table of this checkout; the fixture registry is built from it independently of the checker."""
    with (DIRECTORY / name).open(encoding="utf-8", newline="") as source:
        return list(csv.DictReader(source, delimiter="\t"))


def assignments():
    """Return each advisory's (suite, cell) pairs from this checkout's cells.tsv."""
    pairs = {row["advisory_id"]: set() for row in INVENTORY}
    for row in table("cells.tsv"):
        pairs[row["advisory_id"]].update((suite, row["cell"]) for suite in row["suites"].split("·"))
    return pairs


INVENTORY = table("advisories.tsv")
BINDINGS = assignments()


def registry(release="v0.1"):
    """Register one fixture subtest for every binding the release requires."""
    cases = {}
    for row in INVENTORY:
        for suite, cell in sorted(BINDINGS[row["advisory_id"]]):
            if evidence.released((suite, cell), release):
                cases.setdefault(row["advisory_id"], []).append({
                    "suite": suite, "cell": cell, "required_scope": row["required_cells"], "package": PACKAGE,
                    "test": f"TestLedger/{suite}/{cell.replace(' ', '_')}/{row['advisory_id']}",
                    **({"tags": ["integration"], "runtime_boundary": "docker"} if cell.endswith(" 런타임") else {}),
                })
    return cases


def subtests(cases):
    return [case["test"].removeprefix("TestLedger/") for rows in cases.values() for case in rows]


def source(names, behavior):
    return f"""package fixture

import "testing"

var names = []string{{{", ".join(json.dumps(name, ensure_ascii=False) for name in names)}}}

var behavior = map[string]string{{{", ".join(f"{json.dumps(k, ensure_ascii=False)}: {json.dumps(v)}" for k, v in behavior.items())}}}

func TestLedger(t *testing.T) {{
	for _, name := range names {{
		t.Run(name, func(t *testing.T) {{
			switch behavior[name] {{
			case "fail":
				t.Fatal("boundary accepted the input")
			case "skip":
				t.Skip("not run")
			case "silent":
			default:
				t.Log("runtime effect D: state=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa input rejected")
			}}
		}})
	}}
}}
"""


class LedgerTest(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.repo, self.evidence = root / "candidate", root / "evidence"
        ledger = self.repo / "test/security/rc"
        ledger.mkdir(parents=True)
        for name in ("evidence.py", "advisories.tsv", "cells.tsv"):
            shutil.copy2(DIRECTORY / name, ledger / name)
        (self.repo / "scripts/ci").mkdir(parents=True)
        (self.repo / "go.mod").write_text(f"module {evidence.MODULE}\n\ngo 1.22\n", encoding="utf-8")
        self.git("init", "-q")

    def git(self, *args):
        return subprocess.run(["git", "-C", self.repo, "-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid",
                               "-c", "commit.gpgsign=false", *args], check=True, capture_output=True, text=True).stdout.strip()

    def candidate(self, cases, names=None, behavior=None, gate=0, cells=None, release="v0.1\n"):
        (self.repo / "test/security/rc/cases.json").write_text(json.dumps(cases, ensure_ascii=False), encoding="utf-8")
        marker = self.repo / "RELEASE"
        if release is None:
            marker.unlink(missing_ok=True)
        else:
            marker.write_text(release, encoding="utf-8")
        check = self.repo / "scripts/ci/check"
        check.write_text(GATE.format(gate), encoding="utf-8")
        check.chmod(0o755)
        if cells is not None:
            (self.repo / "test/security/rc/cells.tsv").write_text(cells, encoding="utf-8")
        test = self.repo / "internal/fixture/fixture_test.go"
        test.parent.mkdir(parents=True, exist_ok=True)
        test.write_text(source(subtests(cases) if names is None else names, behavior or {}), encoding="utf-8")
        self.git("add", "-A")
        self.git("commit", "-qm", "candidate")

    def check(self, *args, env=None):
        result = subprocess.run([sys.executable, "-I", self.repo / "test/security/rc/evidence.py", self.evidence, "--strict", *args],
                                capture_output=True, text=True, check=False, env=env)
        report = self.evidence / "rc-security.json"
        return result, json.loads(report.read_text(encoding="utf-8")) if report.exists() else None

    def results(self, report):
        return {case["test"]: case["result"] for row in report["advisories"] for case in row["cases"]}

    def commit_link(self, path, target):
        """Commit path as a symlink to target that holds its former content, as in the RCB2-001 report."""
        link = self.repo / path
        link.rename(link.parent / target)
        link.symlink_to(target)
        self.git("add", "-A")
        self.git("commit", "-qm", f"move {path} behind a symlink")

    def test_ready_only_for_observed_runs_of_the_committed_candidate(self):
        cases = registry()
        self.candidate(cases)
        result, report = self.check()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(report["ready"] and not report["dirty"] and report["candidate_sha"] == self.git("rev-parse", "HEAD"))
        self.assertEqual(len(self.results(report)), sum(map(len, cases.values())))
        for outcome in self.results(report).values():
            self.assertEqual(outcome["status"], "passed", outcome)
            self.assertEqual(len(outcome["observations"]), 1)
            self.assertTrue(outcome["candidate_digest"].startswith("sha256:"))
        self.assertEqual(set(report["candidate_digests"]), {PACKAGE, PACKAGE + " integration"})
        self.assertEqual(report["security_gate"]["exit_code"], 0)
        self.assertEqual((report["release"], report["candidate_release"]), ("v0.1", "v0.1"))
        self.assertEqual(sorted(path.name for path in self.evidence.iterdir()), sorted(evidence.OUTPUTS))
        public = json.loads((self.evidence / "rc-security-public.json").read_text(encoding="utf-8"))
        self.assertEqual(set(public), {"candidate_sha", "release", "candidate_release", "ready", "advisories"})
        self.assertEqual({key for row in public["advisories"] for key in row}, {"id", "class", "result", "tests", "out_of_release"})
        self.assertNotIn("observations", json.dumps(public))
        later = sum(len(row["out_of_release"]) for row in report["advisories"])
        self.assertIn(f"부분 관측 시험 0건, 해당 출시 범위 밖 {evidence.LATER} {later}건(둘 다 통과로 세지 않음)", result.stdout)

        result, report = self.check("--release", "v0.2")
        self.assertEqual(result.returncode, 1, "후속 출시의 미바인딩 셀을 통과로 셌습니다.")
        self.assertIn("RC 원장 미준비 사유", result.stdout)
        self.assertTrue(any("미바인딩" in reason and "v0.2" in reason for reason in report["reasons"]))

    def test_runtime_pass_requires_the_registered_scope_and_effects(self):
        case = {"cell": "v0.1 런타임", "package": PACKAGE, "test": "TestLedger/runtime"}
        event = {"Package": PACKAGE, "Test": case["test"]}
        moment = "2026-12-05T00:00:00Z"
        same, other = "a" * 64, "b" * 64
        d = f"fixture_test.go:12: runtime effect D: state={same}={same} engine unchanged"
        bare_d = "fixture_test.go:12: runtime effect D: engine unchanged"
        changed_d = f"fixture_test.go:12: runtime effect D: state={same}={other}"
        control = "00000000-0000-4000-8000-0000000001e1"
        k = f"fixture_test.go:13: runtime effect K Gateway: control={control} signed=1 refused=E-AGENT-003 cluster={same}={same} work=4/9/9/9=4/9/9/9"
        bare = "fixture_test.go:13: runtime effect K Gateway: route unchanged"
        changed = f"fixture_test.go:13: runtime effect K Gateway: control={control} signed=1 refused=E-AGENT-003 cluster={same}={other} work=4/9/9/9=4/9/9/9"
        issued = f"fixture_test.go:13: runtime effect K Gateway: control={control} signed=1 refused=E-AGENT-003 cluster={same}={same} work=4/9/9/9=5/9/9/9"
        unissued = f"fixture_test.go:13: runtime effect K Gateway: control={control} signed=0 refused=E-AGENT-003 cluster={same}={same} work=4/9/9/9=4/9/9/9"
        dispatch = "fixture_test.go:14: runtime dispatch: issued=3/4/9/9=3/4/9/9"
        executed = "fixture_test.go:14: runtime dispatch: journal=0 adapter_calls=0 control_calls=2"
        upgrade = f"fixture_test.go:14: runtime dispatch: started=0 binary={same}={same}"
        constant = "fixture_test.go:14: runtime dispatch: issuance=0 adapter_calls=0"
        reissued = "fixture_test.go:14: runtime dispatch: issued=3/4/9/9=3/5/9/9"
        uncounted = "fixture_test.go:14: runtime dispatch: journal=0 adapter_calls=0 control_calls=0"
        called = "fixture_test.go:14: runtime dispatch: journal=0 adapter_calls=1 control_calls=2"
        replaced = f"fixture_test.go:14: runtime dispatch: started=0 binary={same}={other}"
        head, older = "c" * 40, "d" * 40
        bundle = f"fixture_test.go:11: release bundle: source={head} agent=sha256:{same}"
        stale = f"fixture_test.go:11: release bundle: source={older} agent=sha256:{same}"
        for boundary, registered, actual, outputs, want in (
                ("docker", [], [], [d], "partial"),
                ("docker", ["integration"], [], [d], "partial"),
                ("docker", ["e2e", "integration"], ["e2e", "integration"], [d], "partial"),
                ("docker", ["deploy", "integration"], ["deploy", "integration"], [d], "passed"),
                ("docker", ["integration"], ["integration"], [k], "partial"),
                ("shared", ["integration"], ["integration"], [d, dispatch], "partial"),
                ("shared", ["integration"], ["integration"], [k], "partial"),
                ("shared", ["integration"], ["integration"], [d, k], "passed"),
                ("shared", ["integration"], ["integration"], [d, bare], "partial"),
                ("shared", ["integration"], ["integration"], [d, changed], "partial"),
                ("shared", ["integration"], ["integration"], [d, issued], "partial"),
                ("shared", ["integration"], ["integration"], [d, unissued], "partial"),
                ("common", ["integration"], ["integration"], [d], "partial"),
                ("common", ["e2e", "integration"], ["e2e", "integration"], [d, dispatch], "passed"),
                ("common", ["integration"], ["integration"], [d, executed], "passed"),
                ("common", ["integration"], ["integration"], [d, upgrade, bundle], "passed"),
                ("common", ["integration"], ["integration"], [d, upgrade], "partial"),
                ("common", ["integration"], ["integration"], [d, upgrade, stale], "partial"),
                ("common", ["integration"], ["integration"], [d, upgrade, bundle, stale], "partial"),
                ("common", ["integration"], ["integration"], [d, dispatch, stale], "partial"),
                ("common", ["integration"], ["integration"], [bare_d, dispatch], "partial"),
                ("common", ["integration"], ["integration"], [changed_d, dispatch], "partial"),
                ("docker", ["integration"], ["integration"], [bare_d], "partial"),
                ("docker", ["integration"], ["integration"], [changed_d], "partial"),
                ("common", ["integration"], ["integration"], [d, constant], "partial"),
                ("common", ["integration"], ["integration"], [d, reissued], "partial"),
                ("common", ["integration"], ["integration"], [d, uncounted], "partial"),
                ("common", ["integration"], ["integration"], [d, called], "partial"),
                ("common", ["integration"], ["integration"], [d, replaced], "partial"),
                ("k-gateway", ["integration"], ["integration"], [k], "passed")):
            with self.subTest(boundary=boundary, registered=registered, actual=actual, outputs=outputs):
                run = {"environment": {"tags": actual}, "passed": True,
                       "events": [dict(event, Action="run"),
                                  *(dict(event, Action="output", Output=output) for output in outputs),
                                  dict(event, Action="pass", Time=moment)]}
                binding = dict(case, runtime_boundary=boundary, tags=registered)
                self.assertEqual(evidence.observe(binding, run, head)["status"], want)

    def test_runtime_ledger_uses_independent_top_level_runs(self):
        package = evidence.MODULE + "/test/e2e"
        builder = {"package": package, "test": "TestBuilderAdvisories/E2E-06/id", "tags": ["integration"]}
        backup = dict(builder, test="TestRuntimeAdvisories/E2E-13/id")
        self.assertNotEqual(evidence.group(builder), evidence.group(backup))
        self.assertEqual(evidence.group(builder)[:2], evidence.group(backup)[:2])
        self.assertEqual(evidence.group(dict(builder, tags=["e2e", "integration"]))[-1], "")

    def test_gateway_cells_run_in_the_disposable_profile(self):
        docker = {"package": evidence.K_GATEWAY_PACKAGE, "test": "TestGatewayRuntimeAdvisories/CT-POL-01/id",
                  "tags": ["integration"], "runtime_boundary": "shared"}
        shard = evidence.K_GATEWAY_SHARD + "+TestGatewayRuntimeAdvisories"
        self.assertEqual(evidence.group(docker)[-1], shard)
        self.assertEqual(evidence.group(dict(docker, runtime_boundary="k-gateway"))[-1], shard)
        # Each top-level test is its own profile run within the (package, tags) budget of 06:789.
        self.assertNotEqual(evidence.group(dict(docker, test="TestGatewayRouteAdvisories/CT-POL-01/id")), evidence.group(docker))
        self.assertEqual(evidence.K_GATEWAY_BUDGET, "600s")
        self.assertEqual(evidence.group(dict(docker, runtime_boundary="docker", test="TestDockerRouteAdvisories/CT-POL-01/id"))[-1], "")
        self.assertEqual(evidence.group(dict(docker, runtime_boundary="common"))[-1], shard)
        self.assertFalse(evidence.group(dict(docker, package=evidence.MODULE + "/test/e2e"))[-1].startswith(evidence.K_GATEWAY_SHARD))
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            binary, log = directory / "built.test", directory / "run.json"
            binary.write_bytes(b"binary")
            package = evidence.K_GATEWAY_PACKAGE
            lines = ["일회용 k3s 프로필=gateway", json.dumps({"Action": "run", "Package": package, "Test": "TestA"}),
                     json.dumps({"Action": "pass", "Package": "other"}), "{not json", json.dumps({"Action": "pass", "Package": package})]
            def profile(command, cwd, env, stdout, **_):
                self.assertEqual(tuple(command), evidence.K_GATEWAY_LAB)
                self.assertEqual((env["CODENAME_TEST_K3S_PRODUCT"], env["R3B_TEST_RUN"]), ("1", "^(TestA|TestB)$"))
                self.assertTrue((Path(env["R3B_PREBUILT_TEST_DIR"]) / "docker.test").is_file())
                stdout.write("\n".join(lines).encode())
                return subprocess.CompletedProcess(command, 3)
            built = subprocess.CompletedProcess([], 0)
            with mock.patch.object(evidence.subprocess, "run", profile), mock.patch.object(evidence, "go", return_value=built):
                status = evidence.gateway_cells(directory, directory, binary, package, {"TestB", "TestA"}, log)
            self.assertEqual(status, 3)
            self.assertEqual([json.loads(line)["Action"] for line in log.read_text().splitlines()], ["run", "pass"])

    def test_routing_cells_run_in_the_access_lab(self):
        case = {"package": evidence.ACCESS_PACKAGE, "test": "TestSpoolRedactionAdvisories/CT-SEC-01/id",
                "tags": ["integration"], "runtime_boundary": "common"}
        self.assertEqual(evidence.group(case)[-1], evidence.ACCESS_SHARD)
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            binary, log = directory / "routing.test", directory / "run.json"
            package = evidence.ACCESS_PACKAGE
            lines = ["정리 cn-r5b-x", json.dumps({"Action": "run", "Package": package, "Test": "TestA"}),
                     json.dumps({"Action": "pass", "Package": "other"}), json.dumps({"Action": "pass", "Package": package})]
            def lab(command, cwd, env, stdout, **_):
                self.assertEqual(tuple(command[:-1]), evidence.ACCESS_LAB)
                self.assertEqual(command[-1], "-test.run=^(TestA)$")
                self.assertIn("600s", command)
                self.assertEqual(env["CN_R5B_PREBUILT_TEST"], str(binary))
                stdout.write("\n".join(lines).encode())
                return subprocess.CompletedProcess(command, 0)
            with mock.patch.object(evidence.subprocess, "run", lab):
                status = evidence.access_cells(directory, binary, package, {"TestA"}, log)
            self.assertEqual(status, 0)
            self.assertEqual([json.loads(line)["Action"] for line in log.read_text().splitlines()], ["run", "pass"])

    def test_forged_records_do_not_replace_a_missing_test(self):
        cases = registry()
        names = subtests(cases)
        missing = "TestLedger/" + names.pop(0)
        self.candidate(cases, names)
        (self.evidence / "rc-go-test").mkdir(parents=True)
        forged = [{"Time": "2026-12-03T00:00:00Z", "Action": action, "Package": PACKAGE, "Test": missing, "Output": "forged\n"}
                  for action in ("run", "output", "pass")] + [{"Time": "2026-12-03T00:00:00Z", "Action": "pass", "Package": PACKAGE}]
        (self.evidence / "rc-go-test/internal.fixture.json").write_text("\n".join(map(json.dumps, forged)), encoding="utf-8")
        (self.evidence / "case-executions.json").write_text(json.dumps({missing: {"status": "passed"}}), encoding="utf-8")
        result, report = self.check()
        self.assertEqual(result.returncode, 1, "위조된 실행 기록으로 원장이 준비됐습니다.")
        self.assertEqual(self.results(report)[missing]["status"], "unrun")
        self.assertEqual(self.results(report)[missing]["reason"], UNRUN)
        self.assertNotIn(missing, (self.evidence / "rc-go-test/internal.fixture.json").read_text(encoding="utf-8"))

    def test_uncommitted_tests_are_not_candidate_evidence(self):
        cases = registry()
        self.candidate(cases, names=[])
        test = self.repo / "internal/fixture/fixture_test.go"
        test.write_text(source(subtests(cases), {}), encoding="utf-8")
        result, report = self.check()
        self.assertEqual(result.returncode, 1)
        self.assertTrue(report["dirty"] and not report["ready"])
        self.assertIn("후보 작업 트리에 커밋되지 않은 변경이 있음", report["reasons"])
        self.assertFalse([test for test, outcome in self.results(report).items() if outcome["status"] == "passed"])

    def test_failed_skipped_and_unobserved_tests_do_not_pass(self):
        cases = registry()
        failing, skipped, silent = [case["test"].removeprefix("TestLedger/") for group in cases.values()
                                    for case in group if not case.get("tags")][:3]
        self.candidate(cases, behavior={failing: "fail"})
        result, report = self.check()
        self.assertEqual(result.returncode, 1)
        outcomes = self.results(report)
        self.assertEqual((outcomes["TestLedger/" + failing]["status"], outcomes["TestLedger/" + failing]["reason"]), ("failed", "시험 실패"))
        self.assertEqual(outcomes["TestLedger/" + skipped]["reason"], "Go 패키지 통과 증거 누락")

        self.candidate(cases, behavior={skipped: "skip", silent: "silent"})
        result, report = self.check()
        self.assertEqual(result.returncode, 1)
        outcomes = self.results(report)
        self.assertEqual((outcomes["TestLedger/" + skipped]["status"], outcomes["TestLedger/" + skipped]["reason"]), ("unrun", "시험 건너뜀"))
        self.assertEqual((outcomes["TestLedger/" + silent]["status"], outcomes["TestLedger/" + silent]["reason"]), ("failed", "직접 관측 출력 누락"))

    def test_registry_binds_required_cells_to_advisory_subtests(self):
        cases = registry()
        advisory, rows = next(iter(cases.items()))
        for change, reason in ((dict(rows[0], test="TestLedger/" + advisory + "-copy"), "권고 ID를 하위 시험 이름에 둔 Go 시험이 아님"),
                               (dict(rows[0], suite="E2E-07"), "잘못된 시험 등록"),
                               (dict(rows[0], required_scope="v0.1 CP"), "설계의 필수 범위 불일치"),
                               (dict(rows[0], partial=None), "부분 관측 사유 오류"),
                               (dict(rows[0], partial=" "), "부분 관측 사유 오류"),
                               (dict(rows[0], classification=" "), "분류 기록 오류"),
                               (dict(rows[0], anchors=None), "분류 기록 오류"),
                               (dict(rows[0], assertions=[]), "단언 목록 오류"),
                               (dict(rows[0], assertions=["T1", " "]), "단언 목록 오류")):
            with self.subTest(reason):
                self.candidate(dict(cases, **{advisory: [change, *rows[1:]]}), names=[])
                result, _ = self.check()
                self.assertEqual(result.returncode, 1)
                self.assertIn(reason, result.stderr)

    def test_failed_rerun_leaves_no_previous_results(self):
        self.candidate(registry())
        result, _ = self.check()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        result, report = self.check("--release", "v0.0")
        self.assertEqual(result.returncode, 1)
        self.assertIn("지원하지 않는 출시 버전 v0.0", result.stderr)
        self.assertIsNone(report)
        self.assertEqual(list(self.evidence.iterdir()), [], "실패한 재실행 뒤 이전 결과가 남았습니다.")

    def test_candidate_release_file_sets_the_required_cells(self):
        self.candidate(registry(), release="v0.2\n")
        result, report = self.check()
        self.assertEqual(result.returncode, 1, "v0.2 후보를 v0.1 필수 셀로 판정했습니다.")
        self.assertEqual((report["release"], report["candidate_release"], report["ready"]), ("v0.2", "v0.2", False))
        self.assertTrue(any("미바인딩" in reason and "v0.2" in reason for reason in report["reasons"]))
        self.assertIn("출시 v0.2, 후보 RELEASE v0.2", result.stdout)

        result, report = self.check("--release", "v0.1")
        self.assertEqual(result.returncode, 1, "후보 출시 버전보다 낮은 지정 버전을 받았습니다.")
        self.assertIn("지정한 출시 버전 v0.1이 후보 출시 버전 v0.2보다 낮음", result.stderr)
        self.assertIsNone(report)

        self.candidate(registry("v0.2"), release="v0.2")
        result, report = self.check()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual((report["release"], report["ready"]), ("v0.2", True))

    def test_release_is_read_from_the_candidate_commit(self):
        self.candidate(registry(), release="v0.2\n")
        (self.repo / "RELEASE").write_text("v0.1\n", encoding="utf-8")
        result, report = self.check()
        self.assertEqual(result.returncode, 1, "작업 트리의 출시 버전 파일로 판정했습니다.")
        self.assertEqual((report["release"], report["candidate_release"], report["dirty"], report["ready"]),
                         ("v0.2", "v0.2", True, False))

    def test_ledger_inputs_are_read_from_the_candidate_commit(self):
        cases = registry()
        advisory, rows = next(iter(cases.items()))
        self.candidate(dict(cases, **{advisory: [dict(rows[0], partial="success response not observed"), *rows[1:]]}))
        ledger = self.repo / "test/security/rc"
        committed = [hashlib.sha256((ledger / name).read_bytes()).hexdigest() for name in ("cells.tsv", "cases.json")]
        # Working-tree edits that a checker reading paths would see: the partial mark drops, the inventory no longer
        # matches its pinned digest and the cell assignment is empty.
        (ledger / "cases.json").write_text(json.dumps(cases, ensure_ascii=False), encoding="utf-8")
        with (ledger / "advisories.tsv").open("a", encoding="utf-8") as inventory:
            inventory.write("\n")
        (ledger / "cells.tsv").write_text("", encoding="utf-8")
        result, report = self.check()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIsNotNone(report, f"작업 트리의 원장 입력으로 판정했습니다: {result.stderr}")
        self.assertEqual([report["assignment_sha256"], report["registry_sha256"], report["dirty"], report["ready"]],
                         [*committed, True, False])
        self.assertEqual(self.results(report)[rows[0]["test"]]["status"], "partial", "작업 트리의 등록부로 판정했습니다.")

    def test_candidate_without_a_valid_release_file_is_not_judged(self):
        for content in (None, "", "v0.0\n", " v0.1\n", "v0.1\n\n", "v0.1\nv0.2\n"):
            with self.subTest(release=content):
                self.candidate(registry(), release=content)
                result, report = self.check()
                self.assertEqual(result.returncode, 1, "출시 버전 파일 없이 기본 출시 버전으로 판정했습니다.")
                self.assertIn("후보 커밋의 출시 버전 파일 RELEASE 오류", result.stderr)
                self.assertIsNone(report)

    def test_ledger_inputs_are_regular_files_of_the_candidate_commit(self):
        cases = registry()
        advisory, rows = next(iter(cases.items()))
        self.candidate(dict(cases, **{advisory: [dict(rows[0], partial="success response not observed"), *rows[1:]]}))
        marked = self.git("rev-parse", "HEAD")
        # The RCB2-001 report: the registry moves behind a symlink, then its target loses the partial mark.
        self.commit_link("test/security/rc/cases.json", "../cases-data.json")
        moved = self.repo / "test/security/cases-data.json"
        moved.write_text(json.dumps(cases, ensure_ascii=False), encoding="utf-8")
        self.git("commit", "-qam", "count the case as passed")
        result, report = self.check()
        self.assertEqual(result.returncode, 1, "심링크 대상에서 부분 관측 표시를 지운 등록부로 준비 완료가 됐습니다.")
        self.assertIn(f"{NOT_REGULAR} test/security/rc/cases.json", result.stderr)
        self.assertIsNone(report)
        self.git("reset", "-q", "--hard", marked)
        self.candidate(cases)
        ready = self.git("rev-parse", "HEAD")
        for path, target in (("test/security/rc/advisories.tsv", "../advisories-data.tsv"),
                             ("test/security/rc/cells.tsv", "../cells-data.tsv"), ("RELEASE", "v0.1"),
                             ("test/security/rc", "rc-data")):
            with self.subTest(path=path):
                self.git("reset", "-q", "--hard", ready)
                self.commit_link(path, target)
                result, report = self.check()
                self.assertEqual(result.returncode, 1, "심링크로 옮긴 원장 입력으로 판정했습니다.")
                self.assertIn(f"{NOT_REGULAR} {path}", result.stderr)
                self.assertIsNone(report)

    def test_export_is_the_candidate_tree(self):
        cases, accept = registry(), self.repo / "internal/fixture/accept.go"
        accept.parent.mkdir(parents=True)
        for attribute, condition in (("export-ignore", "true"), ("export-subst", "\"$Format:%H$\"[0] == '$'")):
            with self.subTest(attribute=attribute):
                # A boundary that accepts the input fails the committed tests...
                accept.write_text(f'package fixture\n\nfunc init() {{\n\tif {condition} {{\n'
                                  f'\t\tpanic("boundary accepted the input")\n\t}}\n}}\n', encoding="utf-8")
                (self.repo / ".gitattributes").unlink(missing_ok=True)
                self.candidate(cases)
                result, report = self.check()
                self.assertEqual((result.returncode, report["ready"]), (1, False), "커밋에서 실패하는 시험으로 판정했습니다.")
                # ...and archive attributes can still drop or rewrite it.
                (self.repo / ".gitattributes").write_text(f"internal/fixture/accept.go {attribute}\n", encoding="utf-8")
                self.candidate(cases)
                result, report = self.check()
                self.assertEqual(result.returncode, 1, "후보 커밋과 다른 내보내기로 판정했습니다.")
                self.assertIn("후보 커밋과 다른 내보내기 internal/fixture/accept.go", result.stderr)
                self.assertIsNone(report)

    def test_registered_tests_are_regular_files_of_the_candidate_commit(self):
        self.candidate(registry())
        ready = self.git("rev-parse", "HEAD")
        for path, target in (("internal/fixture/fixture_test.go", "fixture.txt"), ("internal/fixture", "fixture-data")):
            with self.subTest(path=path):
                self.git("reset", "-q", "--hard", ready)
                self.commit_link(path, target)
                result, report = self.check()
                self.assertEqual(result.returncode, 1, "심링크 뒤의 등록 시험으로 판정했습니다.")
                self.assertIn(f"등록 시험 패키지에 일반 파일이 아닌 항목 {path}", result.stderr)
                self.assertIsNone(report)

    def test_registered_package_requires_ordinary_directories_and_direct_test_sources(self):
        path = "nested/group/fixture"
        directory = ("040000", "tree", "id")
        source = ("100644", "blob", "id")
        directories = {"nested": directory, "nested/group": directory, path: directory}
        tests = {f"{path}/fixture_test.go": source}
        cases = (
            ({"nested": directory, "nested/group": ("120000", "blob", "id")}, "nested/group"),
            ({}, "등록 시험 패키지 경로 없음 nested"),
            ({**directories, f"{path}/sub": directory, f"{path}/sub/fixture_test.go": source}, "등록 시험 소스 없음"),
        )
        for entries, diagnostic in (({**directories, **tests}, None), *cases):
            with self.subTest(diagnostic=diagnostic):
                def listing(sha, *paths, directories=False):
                    return {name: item for name, item in entries.items()
                            if (directories or item[1] != "tree")
                            and (not paths or name == paths[0] or name.startswith(paths[0] + "/"))}

                with mock.patch.object(evidence, "tree", side_effect=listing):
                    if diagnostic is None:
                        evidence.registered_sources("candidate", [path])
                    else:
                        with self.assertRaisesRegex(ValueError, diagnostic):
                            evidence.registered_sources("candidate", [path])

    def checker(self):
        """Load the candidate's checker in this process so that file operations can be interrupted."""
        spec = importlib.util.spec_from_file_location("candidate_evidence", self.repo / "test/security/rc/evidence.py")
        checker = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(checker)
        return checker

    def interrupt(self, operation, failing, calls):
        """Wrap a file operation whose first argument is the evidence output it changes; its failing-th call raises."""
        def interrupted(path, *args, **kwargs):
            if Path(path).parent == self.evidence:
                calls.append(Path(path).name)
                if len(calls) == failing:
                    raise OSError("injected interruption")
            return operation(path, *args, **kwargs)
        return interrupted

    def assert_reports_have_logs(self):
        left = {path.name for path in self.evidence.iterdir()}
        if left & {"rc-security.json", "rc-security-public.json"}:
            self.assertLessEqual({"rc-go-test", "rc-security-gate.log"}, left, f"로그 없는 보고서가 남았습니다: {sorted(left)}")
        if "rc-security-public.json" in left:
            self.assertIn("rc-security.json", left)

    def test_interrupted_finalization_leaves_no_report_without_its_logs(self):
        self.candidate(registry())
        checker, rename = self.checker(), Path.rename
        for failing in range(1, len(evidence.OUTPUTS) + 1):
            moved = []
            move = self.interrupt(lambda target, source: rename(source, target), failing, moved)
            with self.subTest(failing=failing):
                with mock.patch.object(Path, "rename", lambda source, target, move=move: move(target, source)), \
                        contextlib.redirect_stdout(io.StringIO()), \
                        self.assertRaisesRegex(OSError, "injected interruption"):
                    checker.main(self.evidence)
                self.assertEqual(len(moved), failing)
                self.assert_reports_have_logs()

    def test_interrupted_cleanup_leaves_no_report_without_its_logs(self):
        self.candidate(registry())
        checker, unlink, rmtree = self.checker(), Path.unlink, shutil.rmtree
        for failing in range(1, len(evidence.OUTPUTS) + 1):
            removed = []
            with self.subTest(failing=failing):
                with contextlib.redirect_stdout(io.StringIO()):
                    checker.main(self.evidence)
                with mock.patch.object(Path, "unlink", self.interrupt(unlink, failing, removed)), \
                        mock.patch.object(shutil, "rmtree", self.interrupt(rmtree, failing, removed)), \
                        contextlib.redirect_stdout(io.StringIO()), self.assertRaisesRegex(OSError, "injected interruption"):
                    checker.main(self.evidence)
                self.assertEqual(len(removed), failing)
                self.assert_reports_have_logs()

    def test_release_without_required_tests_cannot_pass(self):
        with self.assertRaisesRegex(ValueError, "출시 v0.0의 필수 시험 0건"):
            evidence.required(BINDINGS, "v0.0")
        current = evidence.required(BINDINGS, "v0.1")
        self.assertEqual(sum(len(cases) for cases, _ in current.values()), sum(map(len, registry().values())))

    def test_partial_observation_is_reported_separately(self):
        cases = registry()
        advisory, rows = next(iter(cases.items()))
        partial = dict(rows[0], partial="success response not observed")
        self.candidate(dict(cases, **{advisory: [partial, *rows[1:]]}))
        result, report = self.check()
        self.assertEqual(result.returncode, 1, "부분 관측을 통과로 셌습니다.")
        outcome = self.results(report)[partial["test"]]
        self.assertEqual((outcome["status"], outcome["reason"]), ("partial", "부분 관측: success response not observed"))
        self.assertEqual(report["incomplete"], [advisory])
        self.assertIn("부분 관측 시험 1건", result.stdout)
        public = json.loads((self.evidence / "rc-security-public.json").read_text(encoding="utf-8"))
        self.assertIn({"suite": partial["suite"], "cell": partial["cell"], "package": PACKAGE, "test": partial["test"],
                       "result": "partial"}, [test for row in public["advisories"] for test in row["tests"]])

    def test_failed_security_gate_blocks_ready(self):
        self.candidate(registry(), gate=3)
        result, report = self.check()
        self.assertEqual(result.returncode, 1, "필수 보안 게이트 실패를 준비 완료로 판정했습니다.")
        self.assertFalse(report["ready"])
        self.assertEqual(report["security_gate"]["exit_code"], 3)
        self.assertIn("필수 보안 게이트 실패(scripts/ci/check sec 종료 코드 3)", report["reasons"])
        self.assertIn("fixture security gate sec", (self.evidence / "rc-security-gate.log").read_text(encoding="utf-8"))

    def test_cells_are_bound_only_to_their_assigned_suites(self):
        self.assertIn(("UI-12", "v0.1 CP"), BINDINGS["GHSA-mw6q-2hmg-mhxv"])
        self.assertNotIn(("UI-12", "v0.1 런타임"), BINDINGS["GHSA-mw6q-2hmg-mhxv"])
        self.assertEqual({cell for suite, cell in BINDINGS["GHSA-h67g-mpq5-6ph5"] if suite == "E2E-07"}, {"v0.4 프리뷰"})
        self.assertEqual({cell for suite, cell in BINDINGS["GHSA-gjqq-6r35-w3r8"] if suite == "UP-F-02"}, {"v0.1 CP", "v0.1 런타임"})
        cells = (DIRECTORY / "cells.tsv").read_text(encoding="utf-8")
        web = "GHSA-h52r-jxv9-9vhf\tv0.2 웹\tUI-12\n"
        for change, reason in ((cells.replace(web, ""), "원장의 연결 시험군·필수 셀과 다른 셀 배정 GHSA-h52r-jxv9-9vhf"),
                               (cells.replace(web, web.replace("UI-12", "UI-12·CT-POL-01")), "원장의 연결 시험군·필수 셀과 다른 셀 배정"),
                               (cells + web.replace("v0.2", "v0.3"), "원장에 없는 셀 배정")):
            with self.subTest(reason):
                self.candidate(registry(), cells=change)
                result, _ = self.check()
                self.assertEqual(result.returncode, 1)
                self.assertIn(reason, result.stderr)

    def test_cell_assignments_follow_the_documented_rules(self):
        cells = (DIRECTORY / "cells.tsv").read_text(encoding="utf-8")
        for advisory, cell, before, after in (
                ("GHSA-vx6x-6559-x35r", "v0.1 CP", "CT-POL-01·CH-03", "CT-POL-01"),
                ("GHSA-mw6q-2hmg-mhxv", "v0.1 런타임", "CT-POL-01·CH-03", "CT-POL-01·CH-03·UI-12"),
                ("GHSA-h67g-mpq5-6ph5", "v0.1 런타임", "E2E-06", "E2E-06·E2E-07")):
            row = f"{advisory}\t{cell}\t{before}\n"
            self.assertIn(row, cells)
            removed = set(before.split("·")) - set(after.split("·"))
            cases = registry()
            cases[advisory] = [case for case in cases[advisory] if case["cell"] != cell or case["suite"] not in removed]
            with self.subTest(advisory=advisory, assigned=after):
                self.candidate(cases, cells=cells.replace(row, f"{advisory}\t{cell}\t{after}\n"))
                result, report = self.check()
                self.assertEqual(result.returncode, 1, "배정 규칙과 다른 셀 배정을 받았습니다.")
                self.assertIn(f"배정 규칙과 다른 셀 배정 {advisory} {cell}", result.stderr)
                self.assertIsNone(report)

    def test_serial_and_parallel_runs_judge_every_cell_the_same(self):
        """Cases spread over four packages run as eight groups; one lane and four lanes give the same judgement."""
        cases = registry()
        names = {}
        for index, case in enumerate(case for rows in cases.values() for case in rows):
            case["package"] = f"{PACKAGE}{index % 4}"
            names.setdefault(case["package"], []).append(case["test"].removeprefix("TestLedger/"))
        behavior = {names[f"{PACKAGE}{index}"][index]: kind for index, kind in enumerate(("fail", "skip", "silent"))}
        for package, subtests_of_package in names.items():
            test = self.repo / package.removeprefix(evidence.MODULE + "/") / "fixture_test.go"
            test.parent.mkdir(parents=True, exist_ok=True)
            test.write_text(source(subtests_of_package, behavior), encoding="utf-8")
        self.candidate(cases, names=[])

        def judged(lanes):
            result, report = self.check("--lanes", str(lanes))
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            self.assertEqual(len([line for line in result.stderr.splitlines() if " 계획: " in line]), lanes)
            outcomes = {test: {key: outcome.get(key) for key in ("status", "reason", "observations", "candidate_digest", "log")}
                        for test, outcome in self.results(report).items()}
            files = sorted(path.name for path in (self.evidence / "rc-go-test").iterdir())
            summary = [line for line in result.stdout.splitlines() if line.startswith("Critical 권고")]
            return outcomes, report["reasons"], report["ready"], report["candidate_digests"], files, summary

        serial, parallel = judged(1), judged(4)
        self.assertEqual(len(serial[0]), sum(map(len, cases.values())))
        self.assertEqual(len(serial[4]), 8)
        self.assertEqual({outcome["status"] for outcome in serial[0].values()}, {"passed", "failed", "unrun"})
        self.assertEqual(serial, parallel)

    def test_plan_keeps_the_k3s_chain_in_one_lane_and_balances_the_rest(self):
        registered = json.loads((DIRECTORY / "cases.json").read_text(encoding="utf-8"))
        with mock.patch.dict(evidence.os.environ, {"CODENAME_TEST_RC_K3S": "1"}):
            groups = sorted({evidence.group(case) for rows in registered.values() for case in rows})
            jobs = [(evidence.stem(*key), evidence.K3S_CHAIN if evidence.k3s_group(key[2]) else evidence.stem(*key))
                    for key in groups] + [(evidence.GATEWAY_LAB, evidence.GATEWAY_LAB)]
        profiles = [name for name, chain in jobs if chain == evidence.K3S_CHAIN]
        self.assertEqual(len(profiles), 3)
        for lanes in range(1, evidence.MAX_LANES + 1):
            planned = evidence.plan(jobs, lanes)
            self.assertEqual(sorted(name for lane in planned for name in lane), sorted(name for name, _ in jobs))
            self.assertEqual(len(planned), min(lanes, len({chain for _, chain in jobs})))
            holding = [lane for lane in planned if set(profiles) & set(lane)]
            self.assertEqual(len(holding), 1)
            self.assertEqual([name for name in holding[0] if name in profiles], profiles)
            self.assertEqual(planned, evidence.plan(jobs, lanes))
        load = lambda lane: sum(evidence.COSTS.get(name, evidence.SHORT) for name in lane)
        serial = load(evidence.plan(jobs, 1)[0])
        three, four = evidence.plan(jobs, 3), evidence.plan(jobs, 4)
        # The gateway lab runs beside the k3s chain in another lane; from four lanes on the chain bounds the run.
        self.assertNotIn(evidence.GATEWAY_LAB, next(lane for lane in three if profiles[0] in lane))
        self.assertLess(max(map(load, three)), serial / 2.5)
        self.assertEqual(max(map(load, four)), load(profiles))

    def test_lanes_run_side_by_side_and_chains_in_order(self):
        spans, lock = {}, threading.Lock()

        def job(name, seconds=0.2, error=None):
            def run():
                started = time.monotonic()
                time.sleep(seconds)
                with lock:
                    spans[name] = (started, time.monotonic())
                if error:
                    raise error
                return name
            return run

        functions = {name: job(name) for name in ("a1", "a2", "b", "c", "gate")}
        with contextlib.redirect_stderr(io.StringIO()):
            results = evidence.run_lanes([["a1", "a2"], ["b"], ["c"]], functions, early=("gate",))
        self.assertEqual(results, {name: name for name in functions})
        self.assertLessEqual(spans["a1"][1], spans["a2"][0])
        for name in ("b", "c", "gate"):
            self.assertLess(spans[name][0], spans["a1"][1], f"{name} did not run beside the first lane")

        spans.clear()
        functions = {"bad": job("bad", 0.05, OSError("lab failed")), "late": job("late", 0.3), "after": job("after", 0.05)}
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaisesRegex(OSError, "lab failed"):
            evidence.run_lanes([["bad", "after"], ["late"]], functions)
        self.assertEqual(set(spans), {"bad", "late", "after"}, "a failure stopped the other jobs")

    def test_lane_count_comes_from_the_argument_or_the_environment(self):
        with mock.patch.dict(evidence.os.environ, {evidence.LANES_ENV: ""}):
            self.assertEqual(evidence.lane_count(), evidence.DEFAULT_LANES)
            self.assertEqual(evidence.lane_count("2"), 2)
        with mock.patch.dict(evidence.os.environ, {evidence.LANES_ENV: "4"}):
            self.assertEqual(evidence.lane_count(), 4)
            self.assertEqual(evidence.lane_count("1"), 1)
        for value in ("0", "-1", "two", "1.5", str(evidence.MAX_LANES + 1)):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "레인 수"):
                evidence.lane_count(value)
        cases = registry()
        self.candidate(cases)
        result, report = self.check(env=dict(evidence.os.environ, **{evidence.LANES_ENV: "0"}))
        self.assertEqual(result.returncode, 1)
        self.assertIn("레인 수는", result.stderr)
        self.assertIsNone(report)

    def test_preflight_stops_before_the_lanes_without_pools_or_disk(self):
        used = {evidence.ipaddress.ip_network(net) for net in ("172.17.0.0/16", "172.18.0.0/16", "192.168.10.0/24", "10.42.0.0/24")}
        free = evidence.free_pools(evidence.DOCKER_POOLS, used)
        self.assertEqual(len(free), 31 - 3)
        self.assertNotIn(evidence.ipaddress.ip_network("192.168.0.0/20"), free)
        self.assertEqual(len(evidence.free_pools([{"Base": "10.200.0.0/16", "Size": 24}], used)), 256)

        docker_group = (evidence.MODULE + "/test/integration/docker", ("integration",), "")
        profile = (evidence.K_GATEWAY_PACKAGE, ("integration",), evidence.K_GATEWAY_SHARD + "+TestGatewayHostAdvisories")
        unit = (PACKAGE, (), "")
        lanes = [[evidence.stem(*docker_group)], [evidence.stem(*profile), evidence.stem(*unit)]]
        with mock.patch.dict(evidence.os.environ, {"CODENAME_TEST_RC_K3S": "1"}):
            self.assertEqual(evidence.network_need([docker_group, profile, unit], False, lanes), 4 + 7)
        self.assertEqual(evidence.network_need([unit], True, [[evidence.stem(*unit)]]), 0)

        def docker(*args):
            return {"DefaultAddressPools": "null\n", "DockerRootDir": '"/"\n'}[args[-1].split(".")[1].rstrip("}")]
        scratch = Path(self.enterContext(tempfile.TemporaryDirectory()))
        many = [evidence.ipaddress.ip_network(f"172.{octet}.0.0/16") for octet in range(17, 32)]
        with mock.patch.object(evidence, "docker", docker), mock.patch.object(evidence, "used_subnets", return_value=set(many)), \
                mock.patch.dict(evidence.os.environ, {"CODENAME_TEST_RC_K3S": "1"}):
            lanes = [[evidence.stem(*profile)], [evidence.stem(*docker_group)]]
            with mock.patch.object(evidence, "K3S_PROFILE_NETWORKS", 13), \
                    self.assertRaisesRegex(ValueError, "Docker 주소 풀 여유 16개, 레인 2개에 필요한 망 17개"):
                evidence.preflight([docker_group, profile], False, lanes, scratch)
            with mock.patch.object(evidence, "MIN_FREE_TEMP", 1 << 60), self.assertRaisesRegex(ValueError, "임시 디렉터리 .* 필요"):
                evidence.preflight([docker_group], False, [[evidence.stem(*docker_group)]], scratch)
            with mock.patch.object(evidence, "MIN_FREE_TEMP", 0), mock.patch.object(evidence, "MIN_FREE_DOCKER", 0), \
                    contextlib.redirect_stderr(io.StringIO()) as output:
                evidence.preflight([docker_group], False, [[evidence.stem(*docker_group)]], scratch)
            self.assertIn("주소 풀 여유 16개(필요 4개)", output.getvalue())
        with mock.patch.object(evidence, "docker", side_effect=AssertionError("Docker를 조회함")):
            evidence.preflight([unit], False, [[evidence.stem(*unit)]], scratch)

    def test_cells_inherit_versions_and_release_is_cumulative(self):
        self.assertEqual(evidence.cells("v0.1 CP·런타임 · v0.2 볼륨, v0.2 앱"), ["v0.1 CP", "v0.1 런타임", "v0.2 볼륨", "v0.2 앱"])
        self.assertEqual(evidence.cells("v0.1 런타임 · v0.3 Compose·v0.4 템플릿·v0.7 가져오기, v0.4 템플릿"),
                         ["v0.1 런타임", "v0.3 Compose", "v0.4 템플릿", "v0.7 가져오기"])
        self.assertEqual(evidence.cells("v0.1 런타임 · 1.0 출처"), ["v0.1 런타임", "1.0 출처"])
        self.assertFalse(evidence.released(("CT-VOL-01", "v0.2 볼륨"), "v0.1"))
        self.assertTrue(evidence.released(("CT-VOL-01", "v0.1 런타임"), "v0.2"))
        self.assertFalse(evidence.released(("E2E-01", "1.0 출처"), "v0.7"))


if __name__ == "__main__":
    unittest.main()
