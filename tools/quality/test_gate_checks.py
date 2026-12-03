"""Regression cases for the image, execution path and test-count gates."""

import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile
import unittest


QUALITY = Path(__file__).resolve().parent
ROOT = QUALITY.parents[1]
IMAGE_PATHS = (
    "deploy/lab/edge/run.sh",
    "internal/adapters/buildkit/buildkit.go",
    "test/integration/kubernetes/profile.sh",
    "test/integration/kubernetes/run.sh",
    "test/integration/roles/uid_boundaries.py",
)


def run_gate(name, directory, *args):
    return subprocess.run(
        [sys.executable, "-I", str(QUALITY / name), *args],
        cwd=directory, capture_output=True, text=True,
    )


class TestImagePins(unittest.TestCase):
    def test_image_pin_mutations(self):
        with tempfile.TemporaryDirectory() as directory:
            subprocess.run(["git", "init", "-q", directory], check=True)
            for filename in ("tools/versions.lock", *IMAGE_PATHS):
                target = Path(directory, filename)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes((ROOT / filename).read_bytes())
            healthy = run_gate("image-pins.py", directory)
            self.assertEqual(healthy.returncode, 0, healthy.stderr)
            for filename in IMAGE_PATHS:
                path = Path(directory, filename)
                original = path.read_text()
                actions = ("replace",) if filename.endswith("kubernetes/run.sh") else ("remove", "replace")
                for action in actions:
                    with self.subTest(path=filename, action=action):
                        pattern = r"(@?)sha256:[a-f0-9]{64}"
                        replacement = "" if action == "remove" else r"\g<1>sha256:" + "0" * 64
                        path.write_text(re.sub(pattern, replacement, original, count=1))
                        result = run_gate("image-pins.py", directory)
                        self.assertEqual(result.returncode, 1, result.stderr)
                        self.assertIn(filename, result.stderr)
                        path.write_text(original)


class TestExecutablePaths(unittest.TestCase):
    def test_combined_ancestor_hint(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            paths = [root / name for name in ("perm space", "perm space/a", "perm space/a/b", "perm space/a/b/c")]
            for path in paths:
                path.mkdir()
                path.chmod(0o775)
            other = root / "other"
            other.mkdir()
            other.chmod(0o775)
            result = run_gate("executable-paths.py", directory, str(paths[-1]), str(paths[-2]), str(other))
            self.assertEqual(result.returncode, 2, result.stderr)
            hints = [line for line in result.stderr.splitlines() if line.startswith("권한 수정 명령 ")]
            self.assertEqual(len(hints), 1, result.stderr)
            command = shlex.split(hints[0].removeprefix("권한 수정 명령 "))
            self.assertEqual(command[:3], ["chmod", "go-w", "--"])
            self.assertCountEqual(command[3:], [str(path) for path in [*paths, other]])
            self.assertEqual(result.stderr.count("권한 0775"), 5)
            for path in [*paths, other]:
                os.chmod(path, 0o755)
            self.assertEqual(run_gate("executable-paths.py", directory, str(paths[-1]), str(other)).returncode, 0)


class TestDependencies(unittest.TestCase):
    def test_locked_module_rows_follow_go_mod(self):
        with tempfile.TemporaryDirectory() as directory:
            for filename in ("go.mod", "DEPENDENCIES.md", "tools/versions.lock"):
                target = Path(directory, filename)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes((ROOT / filename).read_bytes())
            healthy = run_gate("dependencies.py", directory)
            self.assertEqual(healthy.returncode, 0, healthy.stderr)
            lock = Path(directory, "tools/versions.lock")
            original = lock.read_text()
            row = re.search(r"^module\|([^|]+)\|([^|\n]+)$", original, re.MULTILINE)
            self.assertIsNotNone(row)
            lock.write_text(original.replace(row[0], f"module|{row[1]}|v0.0.1"))
            failed = run_gate("dependencies.py", directory)
            self.assertEqual(failed.returncode, 1, failed.stderr)
            self.assertIn(f"{row[1]}: go.mod={row[2]}, tools/versions.lock=v0.0.1", failed.stderr)


class TestTestCounts(unittest.TestCase):
    def test_package_with_no_passed_tests(self):
        with tempfile.TemporaryDirectory() as directory:
            baseline = Path(directory, "baseline.json")
            events = Path(directory, "unit.test.jsonl")
            baseline.write_text('{"example.test/probe": 1}')
            package = {"Package": "example.test/probe"}
            package_pass = {**package, "Action": "pass"}

            def check(*cases):
                events.write_text("\n".join(map(json.dumps, (*cases, package_pass))) + "\n")
                return run_gate("check-test-counts.py", directory, str(baseline), str(events))

            passed = check({**package_pass, "Test": "TestProbe"})
            self.assertEqual(passed.returncode, 0, passed.stderr)
            for cases in ((), ({**package, "Action": "skip", "Test": "TestProbe"},)):
                failed = check(*cases)
                self.assertEqual(failed.returncode, 1, failed.stderr)
                self.assertIn("시험 0개", failed.stderr)


class TestLicenseEvidence(unittest.TestCase):
    def test_all_identified_licenses_must_be_allowed(self):
        module = "example.test/library"
        base = f"file://$GOPATH/pkg/mod/{module}@v1.0.0/"
        allowed = [{"value": "Apache-2.0"}, {"value": "BSD-3-Clause"}]
        notice = {
            "value": "sha256:d4290ed64c2edd0fce1d84e3f9dfb2881240fe534def76b8cd29ed6af683e287",
            "urls": [base + "NOTICE"],
        }
        with tempfile.TemporaryDirectory() as directory:
            report = Path(directory, "sbom.json")

            def check(licenses):
                report.write_text(json.dumps({"artifacts": [
                    {"type": "go-module", "name": "github.com/codename-dev/codename"},
                    {"type": "go-module", "name": module, "version": "v1.0.0", "licenses": licenses},
                ]}))
                return run_gate("licenses.py", directory, str(report))

            for evidence in (allowed, [*allowed, notice]):
                result = check(evidence)
                self.assertEqual(result.returncode, 0, result.stderr)

            for evidence in (
                [notice],
                [*allowed, {"value": "GPL-2.0-only"}],
                [*allowed, {**notice, "value": "sha256:" + "0" * 64}],
                [*allowed, {**notice, "urls": [*notice["urls"], base + "COPYING"]}],
            ):
                result = check(evidence)
                self.assertEqual(result.returncode, 1, result.stderr)


if __name__ == "__main__":
    unittest.main()
