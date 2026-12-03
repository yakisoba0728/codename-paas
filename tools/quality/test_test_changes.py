"""Regression cases for the PR test-change gate."""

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
    def test_mutants(self):
        env = {name: value for name, value in os.environ.items()
               if name not in ("CI_TEST_CHANGE_REASON", "GITHUB_EVENT_PATH")}
        with tempfile.TemporaryDirectory() as directory:
            def git(*args):
                subprocess.run(["git", *args], cwd=directory, check=True, capture_output=True)

            git("init", "-q")
            for name, original, _ in CASES.values():
                path = Path(directory, name)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(original + ("\tt.Log(\"probe\")\n}\n" if name.endswith(".go") else ""))
            git("add", ".")
            git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.test", "commit", "-qm", "baseline")
            normal = [sys.executable, "-I", str(GATE), "HEAD"]
            self.assertEqual(subprocess.run(normal, cwd=directory, env=env, capture_output=True).returncode, 0)
            for case, (name, original, mutation) in CASES.items():
                with self.subTest(case=case):
                    path = Path(directory, name)
                    baseline = path.read_text()
                    path.write_text(baseline.replace(original, original + mutation if name.endswith(".go") else mutation))
                    failed = subprocess.run(normal, cwd=directory, env=env, text=True, capture_output=True)
                    self.assertEqual(failed.returncode, 1, failed.stderr)
                    self.assertIn(name, failed.stdout)
                    print(f"{case}: {failed.returncode} ({name})")
                    approved = subprocess.run(normal, cwd=directory, env={**env, "CI_TEST_CHANGE_REASON": case},
                                              capture_output=True)
                    self.assertEqual(approved.returncode, 0)
                    path.write_text(baseline)


if __name__ == "__main__":
    unittest.main()
