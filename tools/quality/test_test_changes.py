"""Regression cases for the test-change gate."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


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
