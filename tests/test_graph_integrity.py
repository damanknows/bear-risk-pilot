"""Regression tests for dependency-graph evidence status distinction (Hypothesis A)."""

import json
from pathlib import Path
import unittest

from bear_audit.evidence import (
    evaluate_repo_validated,
    normalize_and_validate_graph,
    summarize_threshold_denominators,
)
from scripts.run_ablation import evaluate_repo as evaluate_repo_original


FIXTURES = Path(__file__).resolve().parent / "fixtures" / "graph_cases.json"


class TestGraphIntegrity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = json.loads(FIXTURES.read_text(encoding="utf-8"))

    def test_distinguishes_zero_deps_from_empty_unavailable_partial_and_malformed(self):
        expected = {
            "ok_non_empty": "ok",
            "ok_zero_deps": "ok_empty",
            "ok_empty_nodes": "malformed",
            "missing_not_found": "unavailable",
            "partial_unreachable": "partial",
            "partial_node_error": "partial",
            "malformed_bad_edge": "malformed",
            "malformed_duplicate_nodes": "malformed",
        }
        for name, exp_status in expected.items():
            case = self.cases[name]
            res = normalize_and_validate_graph(
                case["payload"],
                case["expected_root_purl"],
                upstream_status=case["upstream_status"],
            )
            self.assertEqual(res.status, exp_status, msg=f"case={name}")

    def test_unreachable_node_preserves_none_depth_and_marks_partial(self):
        case = self.cases["partial_unreachable"]
        res = normalize_and_validate_graph(case["payload"], case["expected_root_purl"])
        self.assertEqual(res.status, "partial")
        self.assertEqual(res.unreachable_count, 1)
        by_name = {n["key"]["name"]: n["depth"] for n in res.nodes}
        self.assertEqual(by_name["direct-pkg"], 1)
        self.assertIsNone(by_name["orphan-pkg"])

    def test_original_ablation_conflates_unavailable_with_no_deps_while_validated_separates(self):
        unavail_rec = {
            "ecosystem": "pypi",
            "repo": "fastapi/fastapi",
            "deps_dev": {"status": "graph_unavailable", "root_scorecard": 7.1, "nodes": []},
            "syft": {"total_components": 250, "missing_purl_pct": 7.6, "osv_toolchain_hits": 0, "osv_third_party_pkgs": 1},
        }
        orig = evaluate_repo_original(unavail_rec)
        val = evaluate_repo_validated(unavail_rec)
        # Original silently collapses unavailable graph into NO_DEPS (0 descendants)
        self.assertEqual(orig["model_d_confidence"], "NO_DEPS")
        self.assertEqual(orig["descendants"], 0)
        # Validated preserves unavailable status with unknown (None) descendant counts
        self.assertEqual(val["graph_evidence_status"], "unavailable")
        self.assertEqual(val["model_d_confidence"], "UNAVAILABLE_GRAPH")
        self.assertIsNone(val["descendants"])

    def test_denominator_accounting_sums_exactly_to_total_roots(self):
        rows = [
            {"graph_evidence_status": "ok", "eligible_for_threshold": True, "below_root_threshold": False},
            {"graph_evidence_status": "ok_empty", "eligible_for_threshold": False, "below_root_threshold": True},
            {"graph_evidence_status": "partial", "eligible_for_threshold": False, "below_root_threshold": False},
            {"graph_evidence_status": "unavailable", "eligible_for_threshold": False, "below_root_threshold": False},
            {"graph_evidence_status": "malformed", "eligible_for_threshold": False, "below_root_threshold": False},
        ]
        denom = summarize_threshold_denominators(rows)
        accounted = (
            denom["eligible_roots"]
            + denom["below_root_threshold"]
            + denom["partial_or_fallback_roots"]
            + denom["unavailable_graph_roots"]
            + denom["malformed_graph_roots"]
        )
        self.assertEqual(accounted, denom["total_roots"])
        self.assertEqual(denom["zero_dep_roots"], 1)


if __name__ == "__main__":
    unittest.main()
