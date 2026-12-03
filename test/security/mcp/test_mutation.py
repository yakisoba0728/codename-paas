"""Regression cases for the mutation harness's verdicts.

Only a guarding test that ran and failed on its expected assertion detects a mutant; a pass is a survivor and
another assertion is reported as such. A build failure, timeout, skipped or missing test, an exit code that
disagrees with the test events and an edit that no longer matches exactly once are harness errors.
"""

import importlib.util
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

# The harness records whether the checkout is clean, so importing it must not leave a bytecode cache behind.
sys.dont_write_bytecode = True
SPEC = importlib.util.spec_from_file_location("mutation", pathlib.Path(__file__).resolve().with_name("mutation.py"))
mutation = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mutation)
GO_DIRECTIVE = next(line for line in (mutation.ROOT / "go.mod").read_text().splitlines() if line.startswith("go "))
GUARD = (".", "TestGuard", "guard removed")


class TestMutationVerdicts(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix="cn-mutation-check-")
        self.addCleanup(scratch.cleanup)
        self.module = pathlib.Path(scratch.name)
        (self.module / "go.mod").write_text(f"module example.test/probe\n\n{GO_DIRECTIVE}\n")

    def judge(self, source):
        (self.module / "probe_test.go").write_text("package probe\n\n" + source)
        return mutation.judge([GUARD], mutation.run_suites(self.module, [GUARD]))[0]

    def test_only_the_expected_assertion_detects(self):
        for source, verdict in (
            ('import "testing"\n\nfunc TestGuard(t *testing.T) { t.Fatal("[mutation assertion] guard removed") }\n', "검출"),
            ('import "testing"\n\nfunc TestGuard(t *testing.T) { t.Log("guard removed"); t.Fatal("another failure") }\n', "다른 단언"),
            ('import "testing"\n\nfunc TestGuard(t *testing.T) { t.Fatal("unrelated") }\n', "다른 단언"),
            ('import "testing"\n\nfunc TestGuard(t *testing.T) {}\n', "생존"),
        ):
            with self.subTest(verdict):
                self.assertEqual(self.judge(source), verdict)

    def test_shutdown_error_cannot_count_as_detection(self):
        source = '''import ("fmt"; "os"; "testing")
func TestMain(m *testing.M) {
    code := m.Run()
    fmt.Println("synthetic shutdown error")
    os.Exit(code)
}
func TestGuard(t *testing.T) { t.Fatal("[mutation assertion] guard removed") }
'''
        with self.assertRaisesRegex(mutation.HarnessError, "synthetic shutdown error"):
            self.judge(source)

    def test_unjudgeable_runs_are_harness_errors(self):
        for name, source, message, timeout in (
            ("build failure", 'import "testing"\n\nfunc TestGuard(t *testing.T) { undefined() }\n', "빌드 실패",
             mutation.TEST_TIMEOUT),
            ("timeout", 'import (\n\t"testing"\n\t"time"\n)\n\n'
             "func TestGuard(t *testing.T) { time.Sleep(time.Minute) }\n", "시험 시간 초과", 2),
            ("skipped test", 'import "testing"\n\nfunc TestGuard(t *testing.T) { t.Skip("no fixture") }\n', "건너뜀",
             mutation.TEST_TIMEOUT),
            ("missing test", 'import "testing"\n\nfunc TestOther(t *testing.T) {}\n', "실행되지 않음",
             mutation.TEST_TIMEOUT),
            ("exit code", 'import (\n\t"os"\n\t"testing"\n)\n\n'
             "func TestMain(m *testing.M) {\n\tm.Run()\n\tos.Exit(3)\n}\n\nfunc TestGuard(t *testing.T) {}\n",
             "종료 코드", mutation.TEST_TIMEOUT),
        ):
            with self.subTest(name), mock.patch.object(mutation, "TEST_TIMEOUT", timeout):
                with self.assertRaisesRegex(mutation.HarnessError, message):
                    self.judge(source)

    def test_every_guard_must_detect(self):
        other = (".", "TestOther", "guard removed")
        results = {GUARD[:2]: ("fail", "    probe_test.go:5: [mutation assertion] guard removed\n"), other[:2]: ("pass", "")}
        self.assertEqual(mutation.judge([GUARD, other], results)[0], "생존")
        results[other[:2]] = ("fail", "    probe_test.go:9: unrelated\n")
        self.assertEqual(mutation.judge([GUARD, other], results)[0], "다른 단언")

    def test_edits_must_match_exactly_once(self):
        for text in ("nothing to edit", "target target"):
            with self.subTest(text), self.assertRaisesRegex(mutation.HarnessError, "변이 대상 불일치"):
                mutation.apply_edits(text, [("target", "")], "drift")

    def test_evidence_rejects_dirty_or_changed_checkout(self):
        checkout = self.module / "repo"
        subprocess.run(["git", "init", "-q", checkout], check=True)
        git = ["git", "-C", str(checkout), "-c", "user.name=gate", "-c", "user.email=gate@example.test",
               "-c", "commit.gpgsign=false"]
        subprocess.run([*git, "commit", "-q", "--allow-empty", "-m", "baseline"], check=True)
        dirty = checkout / "untracked"
        dirty.touch()
        with mock.patch.object(mutation, "ROOT", checkout), mock.patch.object(sys, "argv", ["mutation"]):
            with mock.patch.object(mutation, "run") as run:
                self.assertEqual(mutation.main(), 2)
                run.assert_not_called()
            dirty.unlink()
            for change in (dirty.touch, lambda: subprocess.run(
                    [*git, "commit", "-q", "--allow-empty", "-m", "changed HEAD"], check=True)):
                with mock.patch.object(mutation, "run", side_effect=lambda _: change()):
                    self.assertEqual(mutation.main(), 2)
                dirty.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
