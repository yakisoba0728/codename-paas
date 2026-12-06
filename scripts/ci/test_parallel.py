"""Regression checks for the shared CI plan and evidence collector."""
from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

CI = runpy.run_path("scripts/ci/parallel.py")


class RoleGateTest(unittest.TestCase):
    def setUp(self):
        e2e = Path("test/e2e").resolve()
        with mock.patch.object(sys, "path", [str(e2e), *sys.path]):
            runner = runpy.run_path(str(e2e / "run.py"))
        self.main = runner["main"]
        self.evidence = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.log = self.enterContext(redirect_stdout(io.StringIO()))
        self.enterContext(mock.patch.dict(os.environ, {"CN_TEST_GOOSE": sys.executable}))
        self.enterContext(mock.patch("signal.signal"))
        self.gate = next(job["role_gate"] for job in CI["definitions"]("rc", 6) if job["id"] == "ir6-e2e-roles")
        self.results = {"cleanup": {"status": "passed"}}

        def run_fixture(suite):
            suite.results.update({name: {"status": "passed"} for name in suite.only})
            suite.results.update(self.results)

        self.enterContext(mock.patch.object(runner["Suite"], "run", run_fixture))
        self.enterContext(mock.patch.dict(self.main.__globals__, {"checkout": lambda: ("candidate", False)}))

    def test_role_gate_uses_required_journeys_and_preserves_other_evidence(self):
        self.assertEqual(self.gate["required"],
                         ["E2E-02", "E2E-03", "E2E-05", "E2E-06", "E2E-09", "E2E-10", "E2E-11", "E2E-14", "E2E-23"])
        self.assertEqual(set(self.gate["evidence_only"]), {"E2E-04", "E2E-15", "E2E-29"})
        self.results.update({
            "e2e-04": {"status": "skipped", "reason": "인증서 발급 미연결"},
            "e2e-29": {"status": "failed", "reason": "제품 시험 실패"},
        })
        self.assertEqual(self.main(self.evidence, require_role_pass=True), 0)
        report = json.loads((self.evidence / "e2e-results.json").read_text())
        self.assertEqual(report["role_gate"], self.gate)
        self.assertEqual(set(report["only"]), {key.lower() for key in self.gate["required"] + list(self.gate["evidence_only"])})
        for key in self.gate["required"]:
            self.assertEqual(report["scenarios"][key]["status"], "passed", key)
        table = (self.evidence / "scenario-status.tsv").read_text()
        for key, status in (("E2E-04", "skipped"), ("E2E-15", "partial"), ("E2E-29", "failed")):
            self.assertEqual(report["scenarios"][key]["status"], status, key)
            self.assertIn(f"{key}\t{status}\t", table)
            self.assertIn(self.gate["evidence_only"][key], self.log.getvalue())

    def test_role_gate_requires_a_pass_from_each_required_journey(self):
        for status in ("failed", "skipped"):
            with self.subTest(status=status):
                self.results["e2e-10"] = {"status": status, "reason": "업그레이드 경로 증거 미확보"}
                with self.assertRaisesRegex(RuntimeError, f"필수 역할 여정 미통과 E2E-10={status}"):
                    self.main(self.evidence, require_role_pass=True)
                report = json.loads((self.evidence / "e2e-results.json").read_text())
                self.assertEqual(report["scenarios"]["E2E-10"]["status"], status)

    def test_role_gate_rejects_failed_cleanup(self):
        self.results["cleanup"] = {"status": "failed"}
        self.assertEqual(self.main(self.evidence, require_role_pass=True), 1)

    def test_single_prerequisite_is_not_split_into_characters(self):
        scenario = runpy.run_path("test/e2e/scenarios.py")["scenario"]
        self.assertEqual(scenario("예시", units="외부 관측기").units, ("외부 관측기",))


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

    def test_rc_jobs_prepare_their_locked_docker_images(self):
        commands = Path(self.enterContext(tempfile.TemporaryDirectory()))
        docker = commands / "docker"
        docker.write_text("""#!/bin/sh
set -eu
test "$1" = image
printf '%s\t%s\n' "$2" "$3" >> "$CN_TEST_DOCKER_CALLS"
case "$2" in
    pull) ;;
    inspect) printf '["%s"]\n' "$3" ;;
    *) exit 2 ;;
esac
""")
        docker.chmod(0o755)
        log = commands / "calls"
        env = os.environ | {"PATH": f"{commands}{os.pathsep}{os.environ['PATH']}", "CN_TEST_DOCKER_CALLS": str(log)}
        pins = runpy.run_path("scripts/ci/lab_resources.py")["pins"]()
        roles = ("postgres", "busybox", "docker", "buildkit", "registry", "traefik", "k3s")
        ledger = (*roles, "minio", "netshoot", "pebble", "pebble-challtestsrv", "ubuntu")
        for job, images in (("ir6-e2e-roles", roles), ("ir6-e2e", ledger)):
            with self.subTest(job=job):
                log.unlink(missing_ok=True)
                subprocess.run(["scripts/ci/prepare-runner", "rc-images", job], env=env, check=True, capture_output=True)
                references = ["@".join(pins["image", image][:2]) for image in images]
                self.assertEqual(log.read_text().splitlines(),
                                 [f"{operation}\t{reference}" for reference in references for operation in ("pull", "inspect")])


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

    def test_e2e_waits_for_k3s_archives_and_keeps_the_namespace_smoke_host(self):
        job = next(job for job in CI["definitions"]("rc", 6) if job["id"] == "ir6-e2e")
        self.assertEqual(CI["matrix"](job), "isolated")
        self.assertEqual(job["lab"], "host")

    def test_role_journeys_use_an_independent_isolated_rc_job(self):
        job = next(job for job in CI["definitions"]("rc", 6) if job["id"] == "ir6-e2e-roles")
        self.assertEqual(CI["matrix"](job), "isolated")
        self.assertEqual(job["lab"], "isolated")
        self.assertEqual(CI["dependencies"](job), [])
        self.assertEqual(job["gates"], ["test-e2e-roles"])
        self.assertEqual(job["files"], ["e2e-results.json", "scenario-status.tsv"])
        for profile, round_number in (("rc", 5), ("nightly", 6), ("batch", 0), ("pr", 0)):
            self.assertNotIn(job["id"], {item["id"] for item in CI["definitions"](profile, round_number)})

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
            "product-runtime-advisories": "docker", "product-runtime-e2e-deploy": "docker",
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
            "postgres-r2-enrollment": ("r2",),
            "postgres-r2-product": ("r2",),
            "postgres-r2-route": ("r2",),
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
            for r2_job in (job for job in jobs if job.get("r2_part")):
                self.assertIn("r2-agent-coverage.out", r2_job["files"])
                self.assertIn("r2-agent-packages.txt", r2_job["files"])

            src = CI["MODULE"] + "/internal/adapters/postgres/receipt.go"
            gateway = CI["MODULE"] + "/internal/cp/gateway/gateway.go"
            signer = CI["MODULE"] + "/internal/cp/signer/edge.go"
            adapter = results["postgres"] / "postgres-adapter-coverage.out"
            backup = results["postgres-backup"] / "postgres-backup-coverage.out"
            routing = results["postgres-routing"] / "postgres-routing-coverage.out"
            r2 = results["postgres-r2-route"] / "postgres-r2-coverage.out"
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

    def test_r2_parts_split_the_same_stages_and_merge_agent_coverage(self):
        jobs = [job for job in CI["definitions"]("batch", 0) if job.get("r2_part")]
        script = Path("test/integration/docker/r2-coverage").read_text()
        accepted = script.split('case "$part" in', 1)[1].split(")", 1)[0].strip().split("|")
        self.assertEqual(sorted(job["r2_part"] for job in jobs), sorted(set(accepted) - {"all"}))
        stages = {}
        for block in script.split("if in_part ")[1:]:
            part = block.split(";", 1)[0]
            for line in block.split("\nfi", 1)[0].splitlines():
                if "phase_time r2.coverage." in line:
                    stages.setdefault(part, []).append(line.split("phase_time r2.coverage.", 1)[1].split()[0])
        self.assertEqual(sorted(stage for names in stages.values() for stage in names), sorted([
            "private-image-pull", "enrollment", "product", "node-lifecycle", "return-and-route", "transition",
            "release", "roles"]))
        self.assertEqual({job["gates"][0] for job in jobs}, {"test-migrations-r2"})
        with mock.patch.dict(CI["perform"].__globals__, {"command": mock.Mock()}) as scope:
            CI["perform"](Path("plan"), Path("evidence"), jobs[0], {"ir": 0, "base": ""})
            self.assertEqual(scope["command"].call_args.kwargs["env"]["CN_R2_PART"], jobs[0]["r2_part"])

        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        destination = root / "aggregate"
        destination.mkdir()
        agent, session = CI["MODULE"] + "/cmd/codename-agent", CI["MODULE"] + "/internal/agent/session"
        results = {}
        for index, job in enumerate(jobs):
            results[job["id"]] = root / job["id"]
            results[job["id"]].mkdir()
            (results[job["id"]] / "r2-agent-packages.txt").write_text(f"{agent}\n{session}\n")
            (results[job["id"]] / "r2-agent-coverage.out").write_text(
                f"mode: atomic\n{agent}/main.go:1.1,2.1 1 {int(index == 0)}\n{session}/s.go:1.1,2.1 1 {int(index == 2)}\n")
        reference = {"jobs": jobs}
        merged = CI["verify_r2_agent_coverage"](reference, results, destination)
        self.assertEqual(merged.read_text().splitlines()[1:], [f"{agent}/main.go:1.1,2.1 1 1", f"{session}/s.go:1.1,2.1 1 1"])
        (results[jobs[2]["id"]] / "r2-agent-coverage.out").write_text(f"mode: atomic\n{session}/s.go:1.1,2.1 1 0\n")
        with self.assertRaisesRegex(RuntimeError, "미수집.*session"):
            CI["verify_r2_agent_coverage"](reference, results, destination)
        (results[jobs[1]["id"]] / "r2-agent-packages.txt").write_text(f"{agent}\n")
        with self.assertRaisesRegex(RuntimeError, "서로 다릅니다"):
            CI["verify_r2_agent_coverage"](reference, results, destination)

    def test_runtime_e2e_jobs_keep_the_required_tests(self):
        jobs = {job["id"]: job["product"] for job in CI["definitions"]("batch", 0)
                if job.get("product", {}).get("runner") == "e2e-runtime"}
        required = sorted(test for suite in jobs.values() for test in suite["required"])
        self.assertEqual(required, sorted([
            "TestStackServesTheOwner", "TestStackEnrollsANode", "TestStackEnrollsABuilder", "TestRuntimeAdvisories",
            "TestHarnessWithholdsCredentials", "TestStackCleanupKeepsToItsRun"]))
        self.assertEqual([test for suite in jobs.values() for test in suite.get("deploy_required", ())],
                         ["TestDeployAdvisories"])
        self.assertEqual(jobs["product-runtime-advisories"]["required"], ["TestRuntimeAdvisories"])

    def test_runtime_e2e_parts_name_their_evidence(self):
        product = runpy.run_path("scripts/ci/round-suites.py")["product_e2e"]
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        goose = root / "pinned-goose"
        goose.touch()
        env = {"CN_TEST_GOOSE": str(root / "goose")}
        advisories, execute = mock.Mock(return_value=True), mock.Mock(return_value=True)
        deploy = {"path": "test/e2e", "required": [], "deploy_required": ["TestDeployAdvisories"], "labs": ["postgres"]}
        stack = {"path": "test/e2e", "required": ["TestHarnessWithholdsCredentials"], "ledger_cells": False,
                 "labs": ["postgres"]}
        with mock.patch.dict(product.__globals__, {"product_advisories": advisories, "execute": execute}), \
             mock.patch("os.geteuid", return_value=1000), \
             mock.patch("subprocess.check_output", return_value=str(goose)):
            self.assertTrue(product(root, "product-runtime-e2e-deploy", deploy, root))
            self.assertTrue(product(root, "product-runtime-e2e", stack, root))
            with self.assertRaisesRegex(RuntimeError, "시험이 없습니다"):
                product(root, "empty", {"path": "test/e2e", "required": [], "labs": []}, root)
        advisories.assert_called_once_with(root, "product-runtime-e2e-deploy", "test/e2e", "deploy,integration",
                                           ["TestDeployAdvisories"], ["postgres", "registry"], env=env)
        self.assertEqual(execute.call_args.args[1], "product-runtime-e2e")
        self.assertIn("^(TestHarnessWithholdsCredentials)$", execute.call_args.args[2])
        self.assertEqual(execute.call_args.args[5], ["TestHarnessWithholdsCredentials"])

    def test_workflow_matrices_start_every_planned_job_once(self):
        jobs = CI["definitions"]("batch", 0)
        roles = {job["id"]: CI["matrix"](job) for job in jobs}
        self.assertEqual(roles["build-boot"], None)
        self.assertEqual({name for name, role in roles.items() if role == "isolated"},
                         {job["id"] for job in jobs if job.get("lab") == "isolated"})
        self.assertEqual({name for name, role in roles.items() if role == "binaries"},
                         {"product-runtime-e2e", "product-runtime-e2e-deploy"})
        workflow = Path(".github/workflows/ci-parallel.yml").read_text()
        for role in CI["MATRICES"]:
            self.assertIn(f"fromJSON(needs.plan.outputs.{role})", workflow)
            self.assertIn(f"{role}: ${{{{ steps.plan.outputs.{role} }}}}", workflow)

    def test_binary_jobs_require_build_boot_digests(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        directory = root / "jobs" / "build-boot" / "bin"
        directory.mkdir(parents=True)
        for binary in CI["BINARIES"]:
            (directory / binary).write_bytes(binary.encode())
        manifest = root / "jobs" / "build-boot" / "binaries.sha256"
        CI["write"](manifest, CI["binaries_manifest"](directory))
        job = next(job for job in CI["definitions"]("batch", 0) if job["id"] == "product-runtime-e2e")
        self.assertEqual(CI["dependencies"](job), ["build-boot"])
        with mock.patch.dict(CI["perform"].__globals__, {"command": mock.Mock()}) as scope:
            CI["perform"](root, root / "evidence", job, {"ir": 0, "base": ""})
            env = scope["command"].call_args.kwargs["env"]
            self.assertEqual(Path(env["CN_TEST_VM_BINARY_DIR"]), directory)
            self.assertEqual(Path(env["CN_TEST_VM_BINARY_SHA256"]), manifest)
            (directory / "codename-agent").write_bytes(b"replaced")
            with self.assertRaisesRegex(RuntimeError, "digest 불일치"):
                CI["perform"](root, root / "evidence", job, {"ir": 0, "base": ""})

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
