"""Regression checks for the shared CI plan and evidence collector."""
import json
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest
from types import SimpleNamespace

CI = runpy.run_path("scripts/ci/parallel.py")


class ParallelTest(unittest.TestCase):
    def test_shards_use_observations_and_preserve_the_package_set(self):
        packages = ["d", "c", "b", "a"]
        history = {"b": [1000, 7000, 9000, 10000], "a": [5000]}
        expected = [["b"], ["a", "c", "d"]]
        self.assertEqual(CI["shard_packages"](packages, history), expected)
        self.assertEqual(CI["shard_packages"](reversed(packages), history), expected)

    def test_required_jobs_fail_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            jobs = CI["definitions"]("pr", 0)
            commit = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
            plan = {
                "jobs": jobs, "profile": "pr", "ir": 0, "commit": commit,
                "definition": CI["digest"](Path("scripts/ci/jobs.json")),
            }
            CI["write"](root / "plan.json", plan)
            for job in jobs:
                name = job["id"]
                CI["write"](root / "jobs" / name / "result.json", {
                    "job": name, "plan": CI["identify"](plan), "commit": commit,
                    "status": "passed", "duration_ms": 1,
                })
            args = SimpleNamespace(root=root, artifacts=None)
            lint = root / "jobs" / "lint" / "result.json"
            result = json.loads(lint.read_text())
            for status in ("failed", "cancelled", "skipped"):
                CI["write"](lint, result | {"status": status})
                with self.subTest(status=status), self.assertRaisesRegex(RuntimeError, "실패 .*lint"):
                    CI["aggregate"](args)
            lint.unlink()
            with self.assertRaisesRegex(RuntimeError, "누락 .*lint"):
                CI["aggregate"](args)
            CI["write"](lint, result)
            with self.assertRaisesRegex(RuntimeError, "산출물 누락"):
                CI["aggregate"](args)

    def test_presubmit_includes_isolated_product_jobs(self):
        jobs = {job["id"]: job for job in CI["definitions"]("pr", 0) if "product" in job}
        expected = {
            "product-enrollment": "docker", "product-docker": "docker",
            "product-k3s": "isolated", "product-runbuild": "docker", "product-runtime-e2e": "docker",
        }
        self.assertEqual({name: job["lab"] for name, job in jobs.items()}, expected)
        self.assertEqual(jobs["product-k3s"]["product"]["env"]["CODENAME_TEST_CONNECTOR_FIRST_RELEASE"], "0")
        e2e = jobs["product-runtime-e2e"]
        self.assertIn("TestCriticalAdvisories", e2e["product"]["cp_required"])
        self.assertIn("product-runtime-e2e-cp.test.jsonl", e2e["files"])
        self.assertIn("product-runtime-e2e-cp.lab.json", e2e["files"])
        for name, job in jobs.items():
            self.assertEqual(job["class"], "lab")
            self.assertIn(f"{name}.test.jsonl", job["files"])
            self.assertIn(f"{name}.lab.json", job["files"])

    def test_atomic_coverage_replaces_postgres_unit_blocks(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            unit, lab, merged = [root / name for name in ("unit", "lab", "merged")]
            postgres = CI["MODULE"] + "/internal/adapters/postgres/store.go:1.1,2.1"
            shared = CI["MODULE"] + "/internal/example/demo.go:4.1,5.1"
            unit.write_text(f"mode: atomic\n{postgres} 2 8\n{shared} 1 2\n")
            lab.write_text(f"mode: atomic\n{postgres} 2 3\n{shared} 1 5\n")
            CI["combine_coverage"](merged, [unit], [lab])
            self.assertEqual(merged.read_text().splitlines(), [
                "mode: atomic", f"{postgres} 2 3", f"{shared} 1 7",
            ])


if __name__ == "__main__":
    unittest.main()
