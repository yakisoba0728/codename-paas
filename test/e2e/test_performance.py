"""Exercise performance verdicts with synthetic request and Git observations."""

import json
import os
import subprocess
import tempfile
from pathlib import Path
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from candidate import checkout
from k3s_revision import approved_response
from performance import check_rollout, cleanup_docker, nearest_rank, unexpected_responses
from revision_image import BUILD_ID
from run import journeys
from run_performance import PROFILES, failed_assertions, main, preserve_first_failure, qualify


class PerformanceTest(unittest.TestCase):
    def test_rollout_thresholds(self):
        for errors, rps, routes, accepted in (
            (0, 19.8, 11, True),
            (1, 20, 11, False),
            (0, 19.79, 11, False),
            (0, 20, 10, False),
        ):
            with self.subTest(errors=errors, rps=rps, routes=routes):
                if accepted:
                    check_rollout(errors, rps, routes)
                else:
                    with self.assertRaises(RuntimeError):
                        check_rollout(errors, rps, routes)

    def test_nearest_rank(self):
        with self.assertRaises(ValueError):
            nearest_rank([], 95)
        self.assertEqual(nearest_rank([3], 95), 3)
        self.assertEqual(nearest_rank(range(20, 0, -1), 95), 19)

    def test_hidden_git_files(self):
        for flags, hidden in ((b"H ordinary\0", False), (b"S hidden\0", True), (b"h assumed\0", True)):
            with self.subTest(flags=flags), patch("candidate.output", side_effect=[
                SimpleNamespace(stdout=b"commit\n"), SimpleNamespace(stdout=b""), SimpleNamespace(stdout=flags),
            ]):
                self.assertEqual(checkout(), ("commit", hidden))

    def test_previous_revision_must_finish_during_drain(self):
        blue = {"build": BUILD_ID, "marker": "blue", "instance": "blue-instance"}
        green = {"build": BUILD_ID, "marker": "green", "instance": "green-instance"}
        routes = [{"requested_s": 0, "marker": "blue"},
                  {"requested_s": 1, "marker": "green", "previous": "blue", "drain": {"observed_s": 3}}]
        last_approved = dict(blue, status=200, started_s=2, finished_s=3)
        too_late = dict(blue, status=200, started_s=2.5, finished_s=3.01)
        unapproved = dict(green, status=200, instance="foreign", started_s=4, finished_s=4.1)
        self.assertEqual(unexpected_responses([last_approved, too_late, unapproved], routes,
                                              {"blue": blue, "green": green}), [too_late, unapproved])
        self.assertEqual(routes[1]["last_previous_response_s"], 3)

    def test_k3s_checks_endpoint_instances_and_drain(self):
        endpoints = {"blue": {"blue-pod"}, "green": {"green-pod"}}
        old = {"status": 200, "build": BUILD_ID, "marker": "blue", "instance": "blue-pod", "finished_s": 3}
        self.assertTrue(approved_response(old, endpoints, 3))
        self.assertFalse(approved_response(dict(old, finished_s=3.01), endpoints, 3))
        self.assertFalse(approved_response(dict(old, marker="green"), endpoints, 3))

    def test_cleanup_keeps_attempting_other_resources(self):
        with patch("performance.docker", side_effect=[subprocess.TimeoutExpired("ps", 1), "net-id", "", "", "", ""]) as cli:
            with self.assertRaisesRegex(RuntimeError, "컨테이너"):
                cleanup_docker("run")
            self.assertTrue(any(call.args[0:3] == ("network", "rm", "net-id") for call in cli.call_args_list))

    def test_first_assertion_failure_survives_a_passing_attempt(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            first = {"candidate_sha": "candidate", "started_at": "first", "status": "failed",
                     "classification": "assertion", "qr": {"QR-04": "failed"},
                     "failed_assertions": {"QR-04": "rollout_response_assertion"}}
            preserve_first_failure(root, "dind", root / "first", first)
            retry = {"candidate_sha": "candidate", "started_at": "retry", "status": "passed",
                     "classification": "completed", "qr": {"QR-04": "component"}}
            preserve_first_failure(root, "dind", root / "retry", retry)
            self.assertEqual(retry["status"], "failed")
            self.assertEqual(retry["qr"], {"QR-04": "failed"})
            self.assertEqual(retry["investigation_attempt"]["qr"], {"QR-04": "component"})
            self.assertEqual(retry["first_failure"]["evidence"], "first/performance.json")

    def test_admission_failure_and_rss_failure_have_distinct_qr_states(self):
        with tempfile.TemporaryDirectory() as folder:
            log = Path(folder) / "fixture.log"
            verdicts = PROFILES["cp"]
            report = {"status": "failed", "qr": {"QR-11": "unmeasured"}, "observations": {}}
            qualify(report, verdicts, RuntimeError("PostgreSQL setup failed"), None)
            self.assertEqual(report["classification"], "infrastructure")
            self.assertEqual(report["qr"], {"QR-11": "unmeasured"})
            log.write_text('{"Output":"PERF_QR_FAILURE QR-11 rss_lower_bound_exceeded"}')
            report["observations"]["failed_qr"] = failed_assertions(log)
            qualify(report, verdicts, RuntimeError("RSS threshold exceeded"), None)
            self.assertEqual(report["classification"], "assertion")
            self.assertEqual(report["qr"], {"QR-11": "failed"})
            self.assertTrue(report["observations"]["lower_bound_exceeded"])

    def test_cp_rss_exit_code_and_scope(self):
        for reason, expected in (
            (None, 0),
            ("rss_lower_bound_exceeded", 1),
            ("postgres_rss_budget_exceeded", 1),
            ("api_rss_regression", 1),
        ):
            with self.subTest(reason=reason), tempfile.TemporaryDirectory() as folder:
                def observe(_profile, _suite, result):
                    result["scope"] = "api-worker-diagnostic"
                    if reason:
                        result["failed_qr"] = {"QR-11": reason}
                        raise RuntimeError("RSS fixture assertion")

                suite = SimpleNamespace(run_id="test", docker_residue=lambda: {"containers": 0})
                with (patch.dict(os.environ, CI_EVIDENCE_ROOT=folder),
                      patch("run_performance.signal.signal"),
                      patch("run_performance.checkout", return_value=("candidate", False)),
                      patch("run_performance.load_sample", return_value={"load": [0, 0, 0]}),
                      patch("run_performance.Suite", return_value=suite),
                      patch("run_performance.measure", side_effect=observe)):
                    self.assertEqual(main("cp"), expected)
                report = json.loads(next(Path(folder).glob("perf-cp-*/performance.json")).read_text())
                self.assertEqual(report["qr"], {"QR-11": "failed" if reason else "lab"})
                self.assertEqual(report["observations"].get("lower_bound_exceeded", False),
                                 reason == "rss_lower_bound_exceeded")

    def test_cp_forbidden_activity_invalidates_even_a_passing_attempt(self):
        with tempfile.TemporaryDirectory() as folder:
            def observe(_profile, _suite, result):
                result["invalid_activities"] = [{"activity": "harness_request", "at": "during-window"}]
                result["failed_qr"] = {"QR-11": "rss_lower_bound_exceeded"}

            suite = SimpleNamespace(run_id="test", docker_residue=lambda: {"containers": 0})
            with (patch.dict(os.environ, CI_EVIDENCE_ROOT=folder),
                  patch("run_performance.signal.signal"),
                  patch("run_performance.checkout", return_value=("candidate", False)),
                  patch("run_performance.load_sample", return_value={"load": [0, 0, 0]}),
                  patch("run_performance.Suite", return_value=suite),
                  patch("run_performance.measure", side_effect=observe)):
                self.assertEqual(main("cp"), 1)
            report = json.loads(next(Path(folder).glob("perf-cp-*/performance.json")).read_text())
            self.assertEqual(report["status"], "invalid")
            self.assertEqual(report["qr"], {"QR-11": "unmeasured"})
            self.assertNotIn("first_failure", report)

    def test_diagnostic_profiles_never_grant_release(self):
        for verdicts in PROFILES.values():
            self.assertNotIn("release", verdicts.values())


    def test_upgrade_journey_is_unmeasured(self):
        record = journeys({})["E2E-18"]
        self.assertEqual(record["status"], "skipped")
        self.assertEqual(record["qr"], {"QR-08": "unmeasured"})


if __name__ == "__main__":
    unittest.main()
