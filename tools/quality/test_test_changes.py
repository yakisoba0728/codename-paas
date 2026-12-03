"""Regression cases for the test-change gate."""

import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


GATE = Path(__file__).with_name("test-changes.py").resolve()
CASES = {
    "M3": ("probe_test.go", "func TestProbe(t *testing.T) {\n", '\tt.Skip("disabled")\n'),
    "M4": ("probe_test.go", "func TestProbe(t *testing.T) {\n", "\tif true { return }\n"),
    "M5": ("scripts/ci/live-labs.py", 'LABS = ("TestDinD_IndependentDaemons", "TestDinDOptions")\n',
           'LABS = ("TestDinDOptions",)\n'),
    "M6": ("test/contract/compatibility.sh", 'compare "$frozen"\n', '# compare "$frozen"\n'),
    "M7": ("tools/quality/check-coverage.py", "covered * 5 < total * 4\n", "covered * 5 < total * 1\n"),
}


class TestChangeGate(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.directory = Path(scratch.name)
        self.env = {name: value for name, value in os.environ.items()
                    if name not in ("CI_TEST_CHANGE_REASON", "GITHUB_EVENT_PATH", "GITHUB_EVENT_NAME", "GITHUB_SHA")}
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.name", "Fixture")
        self.git("config", "user.email", "fixture@example.test")

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.directory, text=True, stderr=subprocess.PIPE).strip()

    def write(self, name, content):
        file = self.directory / name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(content)
        return file

    def gate(self, base="HEAD", **env):
        return subprocess.run([sys.executable, "-I", str(GATE), base], cwd=self.directory,
                              env={**self.env, **env}, capture_output=True, text=True)

    def commit(self, message):
        self.git("add", ".")
        self.git("commit", "-qm", message)
        return self.git("rev-parse", "HEAD")

    def assert_candidate(self, result, path):
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn(path, result.stdout)

    def test_mutants(self):
        for name, original, _ in CASES.values():
            self.write(name, original + ('\tt.Log("probe")\n}\n' if name.endswith(".go") else ""))
        self.commit("baseline")
        self.assertEqual(self.gate().returncode, 0)
        for case, (name, original, mutation) in CASES.items():
            with self.subTest(case=case):
                path = self.directory / name
                baseline = path.read_text()
                path.write_text(baseline.replace(original, original + mutation if name.endswith(".go") else mutation))
                self.assert_candidate(self.gate(), name)
                self.assertEqual(self.gate(CI_TEST_CHANGE_REASON=case).returncode, 0)
                path.write_text(baseline)

    def test_added_test_main_skip_and_return(self):
        self.git("commit", "--allow-empty", "-qm", "baseline")
        cases = (
            ("internal/platform/execargv", "func TestMain(m *testing.M) {}"),
            ("internal/workcodec", "func TestMain(m *testing.M) {}"),
            ("probe", 'func TestProbe(t *testing.T) { t.Skip("disabled") }'),
            ("probe", "func TestProbe(t *testing.T) { if true { return } }"),
        )
        for package, body in cases:
            with self.subTest(package=package, body=body):
                name = f"{package}/zz_main_test.go"
                path = self.write(name, f'package {Path(package).name}\nimport "testing"\n{body}\n')
                self.assert_candidate(self.gate(), name)
                self.git("add", name)
                self.assert_candidate(self.gate(), name)
                self.assertEqual(self.gate(CI_TEST_CHANGE_REASON="의도한 시험 변경").returncode, 0)
                self.git("rm", "-f", name)
                self.assertFalse(path.exists())
        self.write("probe_test.go", '//go:build integration\n\npackage probe\nimport "testing"\n'
                   'func TestProbe(t *testing.T) { t.Log("new test") }\n')
        self.assertEqual(self.gate().returncode, 0)

    def test_protected_files_and_signing_exclusion(self):
        fixtures = {
            ".gitattributes": ("*.md text\n", "*.md text eol=lf\n"),
            "internal/fixture/.gitattributes": ("*.md text\n", "*.md text eol=lf\n"),
            "RELEASE": ("v0.2\n", "v0.1\n"),
            "test/integration/runtime/conformance.go": ('t.Fatalf("required")\n', 't.Logf("required")\n'),
            "api/generate.sh": ('check --check\n', 'check --unchecked\n'),
            "test/integration/postgres/sqlc": ('check\n', 'check\nextra\n'),
            "db/migrations/sync-blueprint": ('cmp source target\n', 'cmp source target\nextra\n'),
            "internal/workcodec/signing.go": ('var registry = map[string][]string{\n}\n',
                                              'var registry = map[string][]string{\n"SealingKeyBinding": {"delivery_key_id"},\n}\n'),
            "internal/workcodec/signing_test.go": ('var expectedUnsignedFields = map[string][]string{\n}\n',
                                                   'var expectedUnsignedFields = map[string][]string{\n'
                                                   '"codename.agent.v1.SealingKeyBinding": {"delivery_key_id"},\n}\n'),
        }
        for name, (original, _) in fixtures.items():
            self.write(name, original)
        self.commit("baseline")
        for name, (original, mutant) in fixtures.items():
            with self.subTest(path=name):
                self.write(name, mutant)
                self.assert_candidate(self.gate(), name)
                self.assertEqual(self.gate(CI_TEST_CHANGE_REASON="검토한 보호 경로 변경").returncode, 0)
                self.write(name, original)

    def test_test_diff_disables_attribute_controlled_rendering(self):
        sys.dont_write_bytecode = True
        spec = importlib.util.spec_from_file_location("test_changes_gate", GATE)
        gate = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(gate)
        path = "fixture_test.go"
        patch = '@@ -4 +4 @@\n-\tt.Fatal("unexpected value")\n+\tt.Skip("unavailable")\n'
        with mock.patch.object(gate, "git", return_value=patch) as git:
            changes = list(gate.test_changes(("base", "head"), path))
        args = git.call_args.args
        self.assertIn("--text", args)
        self.assertIn("--no-textconv", args)
        self.assertEqual(changes, [
            f"{path}: 기존 시험 로직 삭제 또는 변경",
            f"{path}: 시험 건너뛰기 또는 조기 종료 추가",
        ])

    def test_rc_ledger_weakening_requires_reason(self):
        cases, cells = "test/security/rc/cases.json", "test/security/rc/cells.tsv"
        case = {"suite": "CT-POL-01", "cell": "v0.1 CP", "required_scope": "v0.1 CP·런타임",
                "package": "github.com/codename-dev/codename/internal/cp/rest",
                "test": "TestCriticalAdvisoryRequests/CT-POL-01/GHSA-vx6x-6559-x35r",
                "partial": "CP 단위 계약 시험은 성공 응답과 저장소 효과를 관측하지 않음"}
        header = "advisory_id\tcell\tsuites\n"
        runtime_row = "GHSA-vx6x-6559-x35r\tv0.1 런타임\tCT-POL-01·CH-03\n"

        def ledger(entry, cp_suites):
            self.write(cases, json.dumps({"GHSA-vx6x-6559-x35r": [entry]}, ensure_ascii=False, indent=2) + "\n")
            self.write(cells, header + f"GHSA-vx6x-6559-x35r\tv0.1 CP\t{cp_suites}\n" + runtime_row)

        ledger(case, "CT-POL-01·CH-03")
        self.write("test/security/rc/evidence.py", "ready = not incomplete\n")
        base = self.commit("baseline")
        # The tampered commit from the RCB-007 report: partial removed and a cell assignment reduced, no reason.
        ledger({key: value for key, value in case.items() if key != "partial"}, "CT-POL-01")
        head = self.commit("count the CP case as passed")
        weakened = (f"{cases}: 부분 관측 표시 삭제", f"{cells}: 셀 배정 축소",
                    f"{cases}: 보호된 게이트 정의 변경", f"{cells}: 보호된 게이트 정의 변경")
        for mode, result in (("local", self.gate(base)), ("push", self.gate("", **self.push(base, head)))):
            with self.subTest(mode=mode):
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                for flag in weakened:
                    self.assertIn(flag, result.stdout)
        self.assertEqual(self.gate(base, CI_TEST_CHANGE_REASON="검토한 원장 변경").returncode, 0)

        ledger(case, "CT-POL-01·CH-03·CT-VOL-01")
        result = self.gate(base)
        self.assert_candidate(result, f"{cells}: 보호된 게이트 정의 변경")
        self.assertNotIn("부분 관측 표시 삭제", result.stdout)
        self.assertNotIn("셀 배정 축소", result.stdout)
        for name, content in (("test/security/rc/evidence.py", "ready = True\n"),
                              ("test/security/rc/advisories.tsv", "advisory_id\n")):
            with self.subTest(path=name):
                self.write(name, content)
                self.assert_candidate(self.gate(base), f"{name}: 보호된 게이트 정의 변경")

    def test_removing_one_of_two_partial_marks_is_flagged(self):
        cases, advisory = "test/security/rc/cases.json", "GHSA-2xjq-p4xx-5x2p"
        marks = [{"suite": suite, "cell": "v0.1 CP", "partial": "CP 단위 계약 시험은 성공 응답을 관측하지 않음"}
                 for suite in ("CT-POL-01", "CT-VOL-01")]
        self.write(cases, json.dumps({advisory: marks}, ensure_ascii=False))
        base = self.commit("baseline")
        unmarked = {"suite": "CT-VOL-01", "cell": "v0.1 CP"}
        self.write(cases, json.dumps({advisory: [marks[0], unmarked]}, ensure_ascii=False))
        self.assert_candidate(self.gate(base), f"{cases}: 부분 관측 표시 삭제")

    def test_rc_ledger_symlink_bypass_is_rejected(self):
        cases, moved = "test/security/rc/cases.json", "test/security/cases-data.json"
        entry = {"suite": "CT-POL-01", "cell": "v0.1 CP", "required_scope": "v0.1 CP·런타임",
                 "package": "github.com/codename-dev/codename/internal/cp/rest",
                 "test": "TestCriticalAdvisoryRequests/CT-POL-01/GHSA-vx6x-6559-x35r",
                 "partial": "CP 단위 계약 시험은 성공 응답과 저장소 효과를 관측하지 않음"}

        def registry(case):
            return json.dumps({"GHSA-vx6x-6559-x35r": [case]}, ensure_ascii=False, indent=2) + "\n"

        self.write(cases, registry(entry))
        base = self.commit("baseline")
        # The RCB2-001 report: a commit with a reason moves the registry behind a symlink outside the protected tree,
        # then a commit without a reason removes the partial mark from the symlink target.
        self.git("mv", cases, moved)
        (self.directory / cases).symlink_to("../cases-data.json")
        linked = self.commit("move the registry behind a symlink\n\nTest-Change-Reason: 검토한 등록부 이동")
        self.write(moved, registry({key: value for key, value in entry.items() if key != "partial"}))
        head = self.commit("count the CP case as passed")
        reason = {"CI_TEST_CHANGE_REASON": "검토한 원장 변경"}
        results = {"local from base": self.gate(base, **reason), "local from link": self.gate(linked, **reason)}
        for name, start, end in (("link", base, linked), ("target", linked, head), ("both", base, head)):
            results[f"push {name}"] = self.gate("", **reason, **self.push(start, end))
        # Returning the registry to a regular file is a symlink change too.
        self.git("rm", "-q", cases)
        (self.directory / cases).parent.mkdir()
        self.git("mv", moved, cases)
        results["push restore"] = self.gate("", **self.push(head, self.commit("restore\n\nTest-Change-Reason: 복원")))
        for name, result in results.items():
            with self.subTest(run=name):
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn(f"{cases}: 보호 경로의 심링크", result.stdout)

    def test_symlinks_at_protected_directories_are_rejected(self):
        self.write("test/security/rc/cells.tsv", "advisory_id\tcell\tsuites\n")
        self.write("internal/backup/testdata/data.sql", "select 1;\n")
        (self.directory / "internal/backup/testdata/acl.sql").symlink_to("data.sql")
        base = self.commit("baseline with a fixture symlink")
        self.assertEqual(self.gate().returncode, 0, "보호 경로 밖의 심링크를 거부했습니다.")
        for directory in ("test/security/rc", "test/security"):
            with self.subTest(directory=directory):
                self.git("reset", "-q", "--hard", base)
                self.git("mv", directory, f"{directory}-data")
                (self.directory / directory).symlink_to(f"{Path(directory).name}-data")
                linked = self.commit(f"move {directory} behind a symlink\n\nTest-Change-Reason: 검토한 디렉터리 이동")
                for result in (self.gate(base), self.gate("", **self.push(base, linked))):
                    self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                    self.assertIn(f"{directory}: 보호 경로의 심링크", result.stdout)
                    self.assertNotIn("acl.sql", result.stdout)

    def test_uncommitted_protected_symlinks_are_rejected(self):
        check = self.write("scripts/ci/check", "#!/bin/sh\nexit 0\n")
        self.commit("baseline")
        check.rename(self.directory / "check.sh")
        check.symlink_to("../../check.sh")
        changed = self.gate(CI_TEST_CHANGE_REASON="검토한 변경")
        check.unlink()
        (self.directory / "check.sh").rename(check)
        (self.directory / "scripts/ci/run").symlink_to("check")
        untracked = self.gate(CI_TEST_CHANGE_REASON="검토한 변경")
        for path, result in (("scripts/ci/check", changed), ("scripts/ci/run", untracked)):
            with self.subTest(path=path):
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn(f"{path}: 보호 경로의 심링크", result.stdout)

    def test_push_before_and_trailers_in_range(self):
        self.write("Makefile", "baseline\n")
        before = self.commit("baseline\n\nTest-Change-Reason: 이전 범위")
        self.write("Makefile", "changed\n")
        head = self.commit("change without reason")
        env = self.push(before, head)
        self.assert_candidate(self.gate("", **env), "Makefile")

        self.git("commit", "--allow-empty", "-qm", "reason\n\nTest-Change-Reason: 검토한 변경")
        self.git("commit", "--allow-empty", "-qm", "follow-up")
        self.assertEqual(self.gate("", **self.push(before, self.git("rev-parse", "HEAD"))).returncode, 0)

    def test_new_branch_uses_main_merge_base(self):
        self.write("Makefile", "baseline\n")
        self.commit("baseline")
        self.git("switch", "-qc", "topic")
        self.write("Makefile", "topic\n")
        head = self.commit("topic change")
        self.assert_candidate(self.gate("", **self.push("0" * 40, head)), "Makefile")

    def test_push_accepts_merge_commit_trailer(self):
        self.write("Makefile", "baseline\n")
        before = self.commit("baseline")
        self.git("switch", "-qc", "topic")
        self.write("Makefile", "topic\n")
        self.commit("topic change")
        self.git("switch", "-q", "main")
        self.git("merge", "--no-ff", "topic", "-m", "merge reviewed change\n\nTest-Change-Reason: 병합 검토")
        self.assertEqual(self.gate("", **self.push(before, self.git("rev-parse", "HEAD"))).returncode, 0)

    def test_pr_body_reason(self):
        self.write("Makefile", "baseline\n")
        self.commit("baseline")
        self.write("Makefile", "changed\n")
        event = self.write(".git/event.json", json.dumps({"pull_request": {"body": "Test change reason: 검토"}}))
        self.assertEqual(self.gate(GITHUB_EVENT_PATH=str(event)).returncode, 0)

    def push(self, before, head):
        event = self.write(".git/event.json", json.dumps({"before": before}))
        return {"GITHUB_EVENT_NAME": "push", "GITHUB_EVENT_PATH": str(event), "GITHUB_SHA": head}


if __name__ == "__main__":
    unittest.main()
