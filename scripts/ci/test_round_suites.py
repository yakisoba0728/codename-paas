"""Check that the IR-6 E2E evidence must be the ledger judged at the candidate release."""

import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("round_suites", Path(__file__).resolve().with_name("round-suites.py"))
round_suites = importlib.util.module_from_spec(spec)
spec.loader.exec_module(round_suites)

SUITE = {"ids": ["E2E-01", "CT-POL-01"]}


class E2EEvidenceTest(unittest.TestCase):
    def evidence(self, **ledger):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        run = root / "run.1"
        run.mkdir()
        (run / "e2e-results.json").write_text(json.dumps({"scenarios": {"E2E-01": {"status": "passed"}}}))
        (run / "rc-security.json").write_text(json.dumps({"ready": True, "release": "v0.1", "candidate_release": "v0.1", **ledger}))
        return root

    def test_ledger_must_be_judged_at_the_candidate_release(self):
        root = self.evidence()
        self.assertEqual(round_suites.e2e_evidence(root, SUITE, "v0.1"), root / "run.1/e2e-results.json")
        for ledger, release in (({}, "v0.2"), ({"release": "v0.2"}, "v0.1"), ({"candidate_release": "v0.2"}, "v0.1"),
                                ({"release": None, "candidate_release": None}, "v0.1"), ({"ready": False}, "v0.1")):
            with self.subTest(ledger=ledger, release=release):
                with self.assertRaisesRegex(RuntimeError, "RC 권고 증거"):
                    round_suites.e2e_evidence(self.evidence(**ledger), SUITE, release)

    def test_candidate_release_comes_from_the_release_file(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root / "RELEASE").write_text("v0.2\n")
        self.assertEqual(round_suites.candidate_release(root), "v0.2")
        (root / "RELEASE").unlink()
        with self.assertRaises(OSError):
            round_suites.candidate_release(root)


if __name__ == "__main__":
    unittest.main()
