"""Regression tests for Scorecard observation completeness and edge cases (Hypothesis C)."""

import json
from pathlib import Path
import unittest

from bear_audit.evidence import validate_scorecard_payload


FIXTURES = Path(__file__).resolve().parent / "fixtures" / "scorecard_cases.json"


class TestScorecardIntegrity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = json.loads(FIXTURES.read_text(encoding="utf-8"))

    def test_missing_null_empty_and_malformed_checks_never_crash_or_zero_score(self):
        miss = validate_scorecard_payload(**self.cases["missing_checks"])
        self.assertEqual(miss.status, "ok_minimal_no_checks")
        self.assertEqual(miss.score, 7.0)
        self.assertEqual(miss.checks_status, "missing")

        null_c = validate_scorecard_payload(**self.cases["checks_null"])
        self.assertEqual(null_c.status, "ok_checks_null")
        self.assertEqual(null_c.score, 7.0)
        self.assertEqual(null_c.checks, [])
        self.assertEqual(null_c.checks_status, "null")

        empty_c = validate_scorecard_payload(**self.cases["empty_checks"])
        self.assertEqual(empty_c.status, "ok")
        self.assertEqual(empty_c.checks_status, "empty")

        partial_c = validate_scorecard_payload(**self.cases["malformed_check_item"])
        self.assertEqual(partial_c.status, "ok_partial_checks")
        self.assertEqual(partial_c.malformed_checks_count, 2)
        self.assertEqual(partial_c.checks, [{"name": "Code-Review", "score": 8}])

    def test_404_429_5xx_and_unmapped_never_become_zero(self):
        for key, exp_status in [
            ("http_404", "not_found"),
            ("http_429", "rate_limited"),
            ("http_503", "error"),
            ("unmapped_repo", "unmapped_repo"),
            ("repo_mismatch", "malformed"),
        ]:
            res = validate_scorecard_payload(**self.cases[key])
            self.assertEqual(res.status, exp_status, msg=f"case={key}")
            self.assertIsNone(res.score, msg=f"case={key} must keep score=None, never 0.0")


if __name__ == "__main__":
    unittest.main()
