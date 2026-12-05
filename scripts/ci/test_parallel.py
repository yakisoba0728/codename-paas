"""Regression checks for the shared CI plan and evidence collector."""
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

CI = runpy.run_path("scripts/ci/parallel.py")


class RunnerPrerequisitesTest(unittest.TestCase):
    def test_plain_runner_only_installs_missing_gate_tools(self):
        home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        workspace = home / "workspace"
        commands = home / "bin"
        workspace.mkdir()
        commands.mkdir()
        for name in ("realpath", "stat", "dirname", "chmod", "env", "timeout"):
            (commands / name).symlink_to(shutil.which(name))
        for name in ("make", "gcc", "git", "flock", "ip", "pgrep", "curl", "openssl", "jq"):
            (commands / name).symlink_to("/bin/true")
        scripts = {
            "id": 'printf "0\\n"',
            "python3": 'test -f "$CN_TEST_PREREQ_YAML"',
            "apt-get": 'printf "%s\\n" "$*" >> "$CN_TEST_PREREQ_APT"; : > "$CN_TEST_PREREQ_YAML"',
        }
        for name, content in scripts.items():
            script = commands / name
            script.write_text("#!/bin/sh\n" + content + "\n")
            script.chmod(0o755)
        yaml = home / "yaml"
        apt = home / "apt"
        env = {"HOME": str(home), "GITHUB_WORKSPACE": str(workspace), "PATH": str(commands),
               "CN_TEST_PREREQ_YAML": str(yaml), "CN_TEST_PREREQ_APT": str(apt)}
        command = ["/bin/bash", "scripts/ci/runner-prereqs", "unit-race-2"]
        yaml.touch()
        subprocess.run(command, env=env, check=True, capture_output=True, text=True)
        self.assertFalse(apt.exists(), "a plain runner must work without ripgrep or APT")

        yaml.unlink()
        subprocess.run(command, env=env, check=True, capture_output=True, text=True)
        update, install = apt.read_text().splitlines()
        self.assertIn("Acquire::https::Timeout=20", update)
        self.assertTrue(update.endswith("update -qq"))
        self.assertTrue(install.endswith("install -y -qq --no-install-recommends libc6-dev python3-yaml"))


class ParallelTest(unittest.TestCase):
    def test_shards_use_observations_and_preserve_the_package_set(self):
        packages = ["d", "c", "b", "a"]
        history = {"b": [1000, 7000, 9000, 10000], "a": [5000]}
        expected = [["b"], ["a", "c", "d"]]
        self.assertEqual(CI["shard_packages"](packages, history), expected)
        self.assertEqual(CI["shard_packages"](reversed(packages), history), expected)

    def test_deploy_advisories_run_separately_from_runtime_and_cp(self):
        product = runpy.run_path("scripts/ci/round-suites.py")["product_e2e"]
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        goose = root / "pinned-goose"
        goose.touch()
        suite = {"path": "test/e2e", "required": ["TestRuntimeAdvisories"],
                 "deploy_required": ["TestDeployAdvisories"], "labs": ["postgres", "dind"]}
        execute = mock.Mock(side_effect=[True, False])
        with mock.patch.dict(product.__globals__, {"product_advisories": execute}), \
             mock.patch("os.geteuid", return_value=1000), \
             mock.patch("subprocess.check_output", return_value=str(goose)):
            self.assertFalse(product(root, "product-runtime-e2e", suite, root))

        env = {"CN_TEST_GOOSE": str(root / "goose")}
        self.assertEqual(execute.call_args_list, [
            mock.call(root, "product-runtime-e2e", "test/e2e", "integration",
                      ["TestRuntimeAdvisories"], ["postgres", "dind"], env=env, timeout="18m"),
            mock.call(root, "product-runtime-e2e-deploy", "test/e2e", "deploy,integration",
                      ["TestDeployAdvisories"], ["postgres", "dind", "registry"], env=env),
        ])

    def test_e2e_uses_nested_evidence_with_an_outer_job_directory(self):
        suite = runpy.run_path("scripts/ci/round-suites.py")["e2e_suite"]
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        child = root / "ir6-e2e-evidence" / "run.sample"

        def execute(_evidence, _name, _command, _package, _labs, extra_env, verify_evidence):
            self.assertEqual(extra_env["CI_JOB_EVIDENCE_DIR"], "")
            self.assertEqual(Path(extra_env["CI_EVIDENCE_ROOT"]), child.parent)
            child.mkdir(parents=True)
            (child / "e2e-results.json").write_text(json.dumps({"scenarios": {"E2E-25": {"status": "passed"}}}))
            (child / "rc-security.json").write_text(json.dumps({"ready": True, "release": "v0.1",
                                                                 "candidate_release": "v0.1"}))
            self.assertEqual(verify_evidence(), child / "e2e-results.json")
            return True

        with mock.patch.dict(os.environ, {"CI_JOB_EVIDENCE_DIR": str(root)}), \
             mock.patch.dict(suite.__globals__, {"execute": execute, "candidate_release": lambda: "v0.1"}):
            self.assertTrue(suite(root, "ir6-e2e", {"ids": ["E2E-25"], "labs": ["postgres"]}))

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

    def test_partial_retry_reuses_only_the_same_run_and_plan(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        artifacts = root / "download"
        jobs = CI["definitions"]("batch", 0)
        commit = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
        plan = {
            "jobs": jobs, "profile": "batch", "ir": 0, "commit": commit,
            "definition": CI["digest"](Path("scripts/ci/jobs.json")),
        }
        CI["write"](root / "plan.json", plan)
        for job in jobs:
            name = job["id"]
            directory = artifacts / f"ci-job-{name}-182638"
            CI["write"](directory / "result.json", {
                "job": name, "plan": CI["identify"](plan), "commit": commit,
                "status": "failed" if name == "lint" else "passed", "duration_ms": 1,
            })
            for filename in job.get("files", ()):
                (directory / filename).write_text("evidence\n")
        args = SimpleNamespace(root=root, artifacts=artifacts)
        lint_directory = artifacts / "ci-job-lint-182638"
        lint = lint_directory / "result.json"
        success = CI["read"](lint) | {"status": "passed"}
        verifier = mock.Mock()
        with mock.patch.dict(os.environ, GITHUB_RUN_ID="182638", GITHUB_RUN_ATTEMPT="3"), \
                mock.patch.dict(CI["aggregate"].__globals__, {"verify_units": verifier}):
            with self.assertRaisesRegex(RuntimeError, "실패 .*lint"):
                CI["aggregate"](args)
            CI["write"](lint, success)
            CI["aggregate"](args)
            verifier.assert_called_once()
            CI["write"](lint, success | {"plan": "a different plan"})
            with self.assertRaisesRegex(RuntimeError, "증거 중복 또는 불일치: lint"):
                CI["aggregate"](args)
            CI["write"](lint, success)
            lint_directory.rename(artifacts / "ci-job-lint-182637")
            with self.assertRaisesRegex(RuntimeError, "증거 중복 또는 불일치: lint"):
                CI["aggregate"](args)

    def test_batch_preserves_all_lab_and_coverage_jobs(self):
        full = CI["definitions"]("pr", 0)
        self.assertEqual(CI["definitions"]("batch", 0),
                         [job for job in full if job["id"] not in {"vuln", "sbom"}]
                         + [next(job for job in CI["definitions"]("round", 6) if job["id"] == "ir6-agentupgrade")])
        self.assertEqual(CI["definitions"]("nightly", 0), full)
        jobs = {job["id"]: job for job in CI["definitions"]("batch", 0)}
        equivalence = jobs["postgres-equivalence"]
        self.assertEqual((equivalence["class"], equivalence["lab"]), ("lab", "docker"))
        self.assertEqual(equivalence["gates"], ["test-migrations-equivalence"])
        self.assertEqual(equivalence["files"], ["postgres-equivalence.log"])

    def test_batch_runs_the_signed_source_suite_at_its_round(self):
        job = next(job for job in CI["definitions"]("batch", 0) if job["id"] == "ir6-agentupgrade")
        self.assertEqual(job["class"], "plain")
        self.assertEqual(job["files"], ["round-suites.json"])
        suite = next(suite for suite in CI["read"](CI["SUITES"]) if suite["path"] == job["suite"])
        self.assertEqual(suite["runner"], "cosign")
        self.assertIn("TestReleaseBuildSignedSource", suite["tests"])
        with mock.patch.dict(CI["perform"].__globals__, {"command": mock.Mock()}) as scope:
            CI["perform"](Path("plan"), Path("evidence"), job, {"ir": 0, "base": ""})
            self.assertEqual(scope["command"].call_args.args[-2:], ("6", "test/integration/agentupgrade"))

    def test_every_job_runs_on_a_hosted_runner(self):
        # The signed source suite needs only the pinned cosign and local files, so it runs on the same GitHub-hosted
        # runner as every other job instead of waiting for a self-hosted label.
        job = next(job for job in CI["definitions"]("batch", 0) if job["id"] == "ir6-agentupgrade")
        suite = next(suite for suite in CI["read"](CI["SUITES"]) if suite["path"] == job["suite"])
        self.assertEqual(suite["labs"], [])
        for workflow in sorted(Path(".github/workflows").glob("*.yml")):
            runners = [line.split(":", 1)[1].strip() for line in workflow.read_text().splitlines()
                       if line.strip().startswith("runs-on:")]
            self.assertTrue(runners, workflow)
            self.assertEqual(set(runners), {"ubuntu-24.04"}, workflow)

    def test_presubmit_includes_isolated_product_jobs(self):
        jobs = {job["id"]: job for job in CI["definitions"]("pr", 0) if "product" in job}
        expected = {
            "docker-conformance": "docker", "docker-rollout": "docker",
            "product-enrollment": "docker", "product-docker": "docker",
            "product-docker-held-authority": "docker", "product-docker-held-retry": "docker",
            "product-k3s": "isolated", "product-k3s-transition": "isolated", "product-k3s-enrollment": "isolated",
            "product-runbuild": "docker", "product-runtime-e2e": "docker",
            "product-cp-e2e": "docker",
        }
        self.assertEqual({name: job["lab"] for name, job in jobs.items()}, expected)
        self.assertEqual(jobs["product-k3s"]["product"]["required"], ["TestK3sProductRollout"])
        transition = jobs["product-k3s-transition"]["product"]
        self.assertEqual(transition["required"], ["TestS3ProductKubernetesTransitionAdoption"])
        self.assertIn(transition["postgres_process_coverage"], jobs["product-k3s-transition"]["files"])
        enrollment = jobs["product-k3s-enrollment"]["product"]
        self.assertEqual(enrollment["env"]["CODENAME_TEST_CONNECTOR_FIRST_RELEASE"], "1")
        self.assertEqual(enrollment["required"], ["TestK3sConnectorEnrollmentProduct"])
        self.assertEqual(enrollment["required_subtests"], ["TestK3sConnectorEnrollmentProduct/first_rollout"])
        cp = jobs["product-cp-e2e"]
        self.assertIn("TestCriticalAdvisories", cp["product"]["required"])
        self.assertIn("postgres-cp-coverage.out", cp["files"])
        self.assertIn("product-runbuild-coverage.out", jobs["product-runbuild"]["files"])
        for name in ("product-docker-held-authority", "product-docker-held-retry"):
            job = jobs[name]
            profile = job["product"]["postgres_process_coverage"]
            self.assertTrue(profile.startswith("postgres-") and profile.endswith("-coverage.out"))
            self.assertIn(profile, job["files"])
        for name in ("docker-conformance", "docker-rollout"):
            self.assertIn(f"{name}-coverage.out", jobs[name]["files"])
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

    def test_postgres_shards_enforce_the_combined_coverage(self):
        expected = {
            "postgres": ("adapter", "api", "integration"),
            "postgres-backup": ("backup", "restore", "checkpoint-rehearsal", "checkpoint-restore"),
            "postgres-routing": ("routing",),
            "postgres-queue": ("queue",),
            "postgres-r2": ("r2",),
            "product-k3s-transition": ("s3-k3s",),
            "product-runbuild": ("runbuild",),
            "product-cp-e2e": ("cp",),
        }
        jobs = [job for job in CI["definitions"]("pr", 0) if job["id"] in expected]
        self.assertEqual({job["id"] for job in jobs}, set(expected))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            destination = root / "aggregate"
            destination.mkdir()
            results = {}
            for job in jobs:
                name = job["id"]
                files = {file for file in job["files"] if file.startswith("postgres-") and file.endswith("-coverage.out")}
                self.assertEqual(files, {f"postgres-{part}-coverage.out" for part in expected[name]})
                results[name] = root / name
                results[name].mkdir()
                for file in files:
                    (results[name] / file).write_text("mode: atomic\n")
            for part in ("routing", "queue"):
                job = next(job for job in jobs if job["id"] == f"postgres-{part}")
                self.assertIn(f"{part}-core-coverage.out", job["files"])
            r2_job = next(job for job in jobs if job["id"] == "postgres-r2")
            self.assertIn("r2-agent-coverage.out", r2_job["files"])

            src = CI["MODULE"] + "/internal/adapters/postgres/receipt.go"
            gateway = CI["MODULE"] + "/internal/cp/gateway/gateway.go"
            signer = CI["MODULE"] + "/internal/cp/signer/edge.go"
            adapter = results["postgres"] / "postgres-adapter-coverage.out"
            backup = results["postgres-backup"] / "postgres-backup-coverage.out"
            routing = results["postgres-routing"] / "postgres-routing-coverage.out"
            r2 = results["postgres-r2"] / "postgres-r2-coverage.out"
            runbuild = results["product-runbuild"] / "postgres-runbuild-coverage.out"
            cp = results["product-cp-e2e"] / "postgres-cp-coverage.out"
            adapter.write_text(f"mode: atomic\n{src}:1.1,2.1 5 1\n{src}:3.1,4.1 1 0\n")
            backup.write_text(f"mode: atomic\n{src}:5.1,6.1 2 0\n")
            route_profile = f"mode: atomic\n{gateway}:1.1,2.1 1 1\n{signer}:1.1,2.1 1 1\n"
            routing.write_text(route_profile)
            r2.write_text(f"mode: atomic\n{src}:3.1,4.1 1 1\n")
            runbuild.write_text(f"mode: atomic\n{src}:7.1,8.1 1 1\n")
            cp.write_text(f"mode: atomic\n{src}:9.1,10.1 1 1\n")
            reference = {"jobs": jobs}
            coverage = CI["verify_postgres_coverage"](reference, results, destination)
            self.assertEqual(coverage.read_text().splitlines(), [
                "mode: atomic", f"{src}:1.1,2.1 5 1", f"{src}:3.1,4.1 1 1", f"{src}:5.1,6.1 2 0",
                f"{src}:7.1,8.1 1 1", f"{src}:9.1,10.1 1 1",
                f"{gateway}:1.1,2.1 1 1", f"{signer}:1.1,2.1 1 1",
            ])
            routing.write_text(f"mode: atomic\n{gateway}:1.1,2.1 1 1\n")
            with self.assertRaises(subprocess.CalledProcessError):
                CI["verify_postgres_coverage"](reference, results, destination)
            routing.write_text(route_profile)
            for profile in (r2, runbuild, cp):
                with self.subTest(profile=profile.name):
                    measured = profile.read_text()
                    profile.write_text(measured.removesuffix("1\n") + "0\n")
                    with self.assertRaises(subprocess.CalledProcessError):
                        CI["verify_postgres_coverage"](reference, results, destination)
                    profile.write_text(measured)
            backup.unlink()
            with self.assertRaises(FileNotFoundError):
                CI["verify_postgres_coverage"](reference, results, destination)

    def test_runbuild_retries_the_same_pinned_image_fetch(self):
        runbuild = runpy.run_path("scripts/ci/runbuild-lab.py")
        load = runbuild["load_image"]
        reference = "@".join(runbuild["pins"]()["image", "busybox"][:2])
        source = ["ctr"]
        fetch = mock.call(*source, "content", "fetch", "--platform", "linux/amd64",
                          "--skip-metadata", reference)
        failure = subprocess.CalledProcessError(1, fetch.args)
        run = mock.Mock(side_effect=[failure, None, None, None, None, None])
        with mock.patch.dict(load.__globals__, {"run": run}), mock.patch("time.sleep"):
            load(source, "dind", reference, "linux/amd64")
        self.assertEqual(run.call_args_list[:2], [fetch, fetch])

        run = mock.Mock(side_effect=failure)
        with mock.patch.dict(load.__globals__, {"run": run}), mock.patch("time.sleep"):
            with self.assertRaises(subprocess.CalledProcessError):
                load(source, "dind", reference, "linux/amd64")
        self.assertEqual(run.call_args_list, [fetch, fetch])

    def test_runbuild_keeps_postgres_and_other_adapter_profiles_separate(self):
        runbuild = runpy.run_path("scripts/ci/runbuild-lab.py")
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        source = root / "runbuild.out"
        postgres = CI["MODULE"] + "/internal/adapters/postgres/runbuild_source.go:1.1,2.1 2 1\n"
        buildkit = CI["MODULE"] + "/internal/adapters/buildkit/build.go:2.1,3.1 1 2\n"
        registry = CI["MODULE"] + "/internal/transport/egress/ociregistry/pull.go:3.1,4.1 1 0\n"
        source.write_text("mode: atomic\n" + postgres + buildkit + registry)
        runbuild["save_coverage"](source, root)
        self.assertEqual((root / "postgres-runbuild-coverage.out").read_text(), "mode: atomic\n" + postgres)
        self.assertEqual((root / "product-runbuild-coverage.out").read_text(), "mode: atomic\n" + buildkit + registry)


if __name__ == "__main__":
    unittest.main()
