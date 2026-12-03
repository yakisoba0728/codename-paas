"""Exercise performance verdicts with synthetic request and Git observations."""

import subprocess
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from candidate import checkout
from k3s_revision import approved_response
from performance import check_rollout, cleanup_docker, nearest_rank, unexpected_responses
from revision_image import BUILD_ID
from run import journeys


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

    def test_upgrade_journey_is_unmeasured(self):
        record = journeys({})["E2E-18"]
        self.assertEqual(record["status"], "skipped")
        self.assertEqual(record["qr"], {"QR-08": "unmeasured"})


if __name__ == "__main__":
    unittest.main()
