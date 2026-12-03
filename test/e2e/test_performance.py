"""Exercise performance verdicts with synthetic request and Git observations."""

from datetime import datetime, timedelta, timezone
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from candidate import checkout
from cp_evidence import audit_harness_runtime, audit_samples
from performance_ledger import digest, preserve_first_failure
from k3s_revision import approved_response, wait_https
from performance import check_rollout, cleanup_docker, nearest_rank, require_route, unexpected_responses
from process import MeasurementFailure
from revision_image import BUILD_ID
from run import journeys
from run_performance import PROFILES, failed_assertions, go_report, main, qualify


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

    def test_ci_first_assertion_survives_a_new_root_and_fail_closed_receipts(self):
        with tempfile.TemporaryDirectory() as folder:
            top = Path(folder)
            root = top / "initial"
            failed = {"QR-04": "rollout_response_assertion"}

            def observe_failure(_profile, _suite, result):
                result["failed_qr"] = failed
                raise RuntimeError("product assertion")

            suite = SimpleNamespace(run_id="test", docker_residue=lambda: {"containers": 0})
            with (patch("run_performance.checkout", return_value=("candidate", False)),
                  patch("run_performance.load_sample", return_value={"load": [0, 0, 0]}),
                  patch("run_performance.Suite", return_value=suite),
                  patch.dict(os.environ, {"CI_EVIDENCE_ROOT": str(root), "CN_PERF_ATTEMPT": "1",
                                          "CN_PERF_PREVIOUS_SHA256": "first"}, clear=True),
                  patch("run_performance.measure", side_effect=observe_failure)):
                self.assertEqual(main("dind", ci=True), 1)
            first = next(root.glob("perf-dind-*/performance-receipt.json"))
            pin = digest(first)
            state = json.loads(first.read_text())
            self.assertEqual(state["report_sha256"], digest(first.with_name("performance.json")))
            for case in ("verified", "tampered", "missing"):
                with self.subTest(case=case):
                    if case == "tampered":
                        first.write_text(json.dumps({**state, "first_failure": None}))
                    elif case == "missing":
                        first.unlink()
                    root = top / case
                    with (patch("run_performance.checkout", return_value=("candidate", False)),
                          patch("run_performance.load_sample", return_value={"load": [0, 0, 0]}),
                          patch("run_performance.Suite", return_value=suite),
                          patch.dict(os.environ, CI_EVIDENCE_ROOT=str(root), CN_PERF_ATTEMPT="2",
                                     CN_PERF_PREVIOUS_RECEIPT=str(first), CN_PERF_PREVIOUS_SHA256=pin),
                          patch("run_performance.measure", return_value=None) as measure):
                        self.assertEqual(main("dind", ci=True), 1)
                    retry = json.loads(next(root.glob("perf-dind-*/performance.json")).read_text())
                    if case == "verified":
                        self.assertEqual(retry["status"], "failed")
                        self.assertEqual(retry["qr"]["QR-04"], "failed")
                        self.assertEqual(retry["first_failure"]["failed_assertions"], failed)
                        self.assertEqual(retry["investigation_attempt"]["qr"]["QR-04"], "component")
                    else:
                        measure.assert_not_called()
                        self.assertFalse(list(root.glob("perf-dind-*/performance-receipt.json")))

    def test_historical_failure_survives_quarantine_expiry(self):
        record = json.loads(Path(__file__).with_name("dind-quarantine.json").read_text())
        report = {"candidate_sha": record["first_failure"]["candidate_sha"], "status": "passed",
                  "qr": {"QR-04": "component"}, "classification": "completed",
                  "quarantine": {**record, "active": False}}
        preserve_first_failure(report, None)
        self.assertEqual(report["classification"], "prior_assertion")
        self.assertEqual(report["qr"], {"QR-04": "failed"})

    def test_markerless_product_failure_is_an_assertion(self):
        for name, profile, test in (("queue", "QR-02", "TestDispatcherConformance"),
                                    ("revocation", "QR-14", "TestIdleRevocationClosesStream")):
            with self.subTest(test=test), tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                log = root / f"{name}.test.jsonl"
                log.write_text(json.dumps({"Action": "fail", "Test": test + "/product"}))
                self.assertEqual(failed_assertions(log, (test,), profile), {profile: f"{test}/product_failed"})
                log.write_text("\n".join(json.dumps(item) for item in (
                    {"Action": "output", "Test": test + "/setup", "Output": f"PERF_QR_SETUP {profile}"},
                    {"Action": "fail", "Test": test + "/setup"}, {"Action": "fail", "Test": test})))
                self.assertEqual(failed_assertions(log, (test,), profile), {})
                log.write_text(json.dumps({"Action": "fail", "Package": name}))
                self.assertEqual(failed_assertions(log, (test,), profile), {})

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
            self.assertEqual(report["qr"], {"QR-11": "invalid"})
            self.assertNotIn("first_failure", report)

    def test_cp_schedule_mutations(self):
        ready = datetime(2026, 12, 3, 1, tzinfo=timezone.utc)
        response = ready + timedelta(seconds=8)
        for case in ("valid", "later_b", "earlier_c", "sample_count", "interval", "gc_anchor", "login_anchor"):
            with self.subTest(case=case):
                lines = [f"PERF_CP_READY ready_at={ready.isoformat()}",
                         f"PERF_CP_LAST_RESPONSE received_at={response.isoformat()}",
                         f"PERF_CP_GC role=api anchor={(ready if case == 'gc_anchor' else response).isoformat()}"]
                delays = {"A": 2, "B": 60 if case == "later_b" else 10, "C": 100 if case == "earlier_c" else 200}
                for window, delay in delays.items():
                    anchor = ready if window == "A" else response
                    if case == "login_anchor" and window != "A":
                        anchor -= timedelta(seconds=1)
                    for step in range(1 if case == "sample_count" else 5):
                        idle = delay + step * (3 if case == "interval" else 0.3)
                        at = anchor + timedelta(seconds=idle)
                        lines.append(f"PERF_CP_SAMPLE window={window} sample={step+1} idle_s={idle:.3f} sampled_at={at.isoformat()}")
                self.assertEqual(bool(audit_samples(lines, complete=True)), case != "valid")

    def test_cp_truncated_log_preserves_observed_limit_violation(self):
        ready = "2026-12-03T01:00:00+00:00"
        response = "2026-12-03T01:00:08+00:00"
        log_lines = [f"PERF_CP_READY ready_at={ready}", f"PERF_CP_LAST_RESPONSE received_at={response}",
                     "PERF_CP_ROLES operational=false count=2",
                     "PERF_CP_SAMPLE window=B sample=1 idle_s=10.000 sampled_at=2026-12-03T01:00:18+00:00 "
                     'roles={"api":{"rss_kib":220000}} rss_kib=253180 postgres_rss_kib=210000 slot_ok=true']
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "rss.test.jsonl").write_text(
                "".join(json.dumps({"Output": line}) + "\n" for line in log_lines) + '{"Action":')
            suite = SimpleNamespace(evidence=root, go=lambda *_args, **_kw: self.fail("fixture must be mocked"))
            result = {}
            with patch.object(suite, "go", side_effect=TimeoutError("stopped before C")):
                with self.assertRaisesRegex(TimeoutError, "stopped before C"):
                    go_report(suite, "rss", (), "", result)
            report = {"observations": result, "qr": {"QR-11": "unmeasured"}}
            qualify(report, PROFILES["cp"], TimeoutError("stopped before C"), None)
            self.assertEqual(report["status"], "failed")
            self.assertEqual(report["qr"]["QR-11"], "failed")
            self.assertTrue(result["lower_bound_exceeded"])

    def test_harness_gc_and_memory_return_are_invalid_only_inside_window(self):
        lines = ["PERF_CP_LAST_RESPONSE received_at=2026-12-03T01:00:08Z",
                 "PERF_CP_USED_END ended_at=2026-12-03T01:03:30Z"]
        fixture = {"Test": "TestPerformanceOnboarding", "Time": "2026-12-03T01:02:08Z"}
        events = [
            {**fixture, "Output": "gc 1 @120s (forced)\n"},
            {**fixture, "Output": "scav 0 KiB work (bg), 512 KiB work (eager) (forced)\n"},
            {**fixture, "Output": "gc 2 @121s\n"},
            {**fixture, "Output": "scav 0 KiB work (bg)\n"},
            {**fixture, "Output": "gc 3 @360s (forced)\n", "Time": "2026-12-03T01:06:08Z"},
            {**fixture, "Output": "    gc 4 @120s (forced)\n"},
        ]
        self.assertEqual([event["activity"] for event in audit_harness_runtime(events, lines)],
                         ["harness_forced_gc", "harness_os_memory_return"])

    def test_edge_route_and_k3s_response_mismatches_are_assertions(self):
        with self.assertRaises(MeasurementFailure) as edge:
            require_route({"generation": 5, "revision": "r5"}, 6, "QR-05")
        self.assertEqual(edge.exception.qr, "QR-05")
        with patch("k3s_revision.request", return_value={"status": 200, "marker": "foreign", "build": BUILD_ID}):
            with self.assertRaises(MeasurementFailure) as k3s:
                wait_https(0, None, 0, {"blue"}, "blue", [], 1)
        self.assertEqual(k3s.exception.qr, "QR-04")

    def test_python_and_make_exit_codes(self):
        repo = Path(__file__).resolve().parents[2]
        with tempfile.TemporaryDirectory() as folder:
            env = {**os.environ, "CI_EVIDENCE_ROOT": folder, "CN_PERF_ATTEMPT": "2",
                   "CN_PERF_PREVIOUS_SHA256": "", "CN_PERF_PREVIOUS_RECEIPT": ""}
            run = subprocess.run([sys.executable, "-EB", "test/e2e/run_performance.py", "--ci", "cp"],
                                 cwd=repo, env=env, capture_output=True, check=False)
            self.assertEqual(run.returncode, 1, run.stderr.decode())
            report = json.loads(next(Path(folder).glob("perf-cp-*/performance.json")).read_text())
            self.assertEqual(report["status"], "failed")
            fake_python = Path(folder, "python3")
            fake_python.write_text("#!/bin/sh\nexit 17\n")
            fake_python.chmod(0o700)
            env["PATH"] = folder + os.pathsep + env["PATH"]
            for target in ("test-perf-cp", "ci-performance", "ci-performance-nightly"):
                with self.subTest(target=target):
                    run = subprocess.run(["make", "--no-print-directory", target, "PERF_PROFILE=cp"],
                                         cwd=repo, env=env, capture_output=True, check=False)
                    self.assertEqual(run.returncode, 2, run.stderr.decode())

    def test_diagnostic_profiles_never_grant_release(self):
        for verdicts in PROFILES.values():
            self.assertNotIn("release", verdicts.values())


    def test_upgrade_journey_is_unmeasured(self):
        record = journeys({})["E2E-18"]
        self.assertEqual(record["status"], "skipped")
        self.assertEqual(record["qr"], {"QR-08": "unmeasured"})


if __name__ == "__main__":
    unittest.main()
