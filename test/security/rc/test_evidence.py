"""Run the RC ledger checker against disposable candidate repositories and forged records."""

import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
DIRECTORY = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("evidence", DIRECTORY / "evidence.py")
evidence = importlib.util.module_from_spec(spec)
spec.loader.exec_module(evidence)

PACKAGE = evidence.MODULE + "/internal/fixture"
UNRUN = "후보 커밋에서 등록한 시험이 한 번 실행되지 않음"


def registry(release="v0.1"):
    """Register one fixture subtest for every binding the release requires."""
    cases = {}
    for row in evidence.read_inventory():
        for suite, cell in sorted(evidence.required_bindings(row)):
            if evidence.released((suite, cell), release):
                cases.setdefault(row["advisory_id"], []).append({
                    "suite": suite, "cell": cell, "required_scope": row["required_cells"], "package": PACKAGE,
                    "test": f"TestLedger/{suite}/{cell.replace(' ', '_')}/{row['advisory_id']}",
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
				t.Log("input rejected; effects 0")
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
        for name in ("evidence.py", "advisories.tsv"):
            shutil.copy2(DIRECTORY / name, ledger / name)
        (self.repo / "go.mod").write_text(f"module {evidence.MODULE}\n\ngo 1.22\n", encoding="utf-8")
        self.git("init", "-q")

    def git(self, *args):
        return subprocess.run(["git", "-C", self.repo, "-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid",
                               "-c", "commit.gpgsign=false", *args], check=True, capture_output=True, text=True).stdout.strip()

    def candidate(self, cases, names=None, behavior=None, commit_tests=True):
        (self.repo / "test/security/rc/cases.json").write_text(json.dumps(cases, ensure_ascii=False), encoding="utf-8")
        test = self.repo / "internal/fixture/fixture_test.go"
        test.parent.mkdir(parents=True, exist_ok=True)
        if commit_tests:
            test.write_text(source(subtests(cases) if names is None else names, behavior or {}), encoding="utf-8")
        self.git("add", "-A")
        self.git("commit", "-qm", "candidate")
        if not commit_tests:
            test.write_text(source(subtests(cases), {}), encoding="utf-8")

    def check(self, *args):
        result = subprocess.run([sys.executable, "-I", self.repo / "test/security/rc/evidence.py", self.evidence, "--strict", *args],
                                capture_output=True, text=True, check=False)
        report = self.evidence / "rc-security.json"
        return result, json.loads(report.read_text(encoding="utf-8")) if report.exists() else None

    def results(self, report):
        return {case["test"]: case["result"] for row in report["advisories"] for case in row["cases"]}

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
        self.assertEqual(list(report["candidate_digests"]), [PACKAGE])
        public = json.loads((self.evidence / "rc-security-public.json").read_text(encoding="utf-8"))
        self.assertEqual(set(public), {"candidate_sha", "release", "ready", "advisories"})
        self.assertEqual({key for row in public["advisories"] for key in row}, {"id", "class", "result", "tests", "out_of_release"})
        self.assertNotIn("observations", json.dumps(public))
        later = sum(len(row["out_of_release"]) for row in report["advisories"])
        self.assertIn(f"해당 출시 범위 밖 {evidence.LATER} {later}건(통과로 세지 않음)", result.stdout)

        result, report = self.check("--release", "v0.2")
        self.assertEqual(result.returncode, 1, "후속 출시의 미바인딩 셀을 통과로 셌습니다.")
        self.assertIn("RC 원장 미준비 사유", result.stdout)
        self.assertTrue(any("미바인딩" in reason and "v0.2" in reason for reason in report["reasons"]))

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
        self.candidate(registry(), commit_tests=False)
        result, report = self.check()
        self.assertEqual(result.returncode, 1)
        self.assertTrue(report["dirty"] and not report["ready"])
        self.assertIn("후보 작업 트리에 커밋되지 않은 변경이 있음", report["reasons"])
        self.assertFalse([test for test, outcome in self.results(report).items() if outcome["status"] == "passed"])

    def test_failed_skipped_and_unobserved_tests_do_not_pass(self):
        cases = registry()
        failing, skipped, silent = subtests(cases)[:3]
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
                               (dict(rows[0], cell="v0.1 UI"), "잘못된 시험 등록"),
                               (dict(rows[0], required_scope="v0.1 CP"), "설계의 필수 범위 불일치")):
            with self.subTest(reason):
                self.candidate(dict(cases, **{advisory: [change, *rows[1:]]}), names=[])
                result, _ = self.check()
                self.assertEqual(result.returncode, 1)
                self.assertIn(reason, result.stderr)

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
