"""Deterministic 8-case OSV querybatch failure-isolation tests (Hypothesis B)."""

import json
from pathlib import Path
import unittest

from bear_audit.evidence import parse_osv_batch_response


FIXTURES = Path(__file__).resolve().parent / "fixtures" / "osv_batch_matrix.json"


class TestOsvBatchIsolation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.matrix = json.loads(FIXTURES.read_text(encoding="utf-8"))

    def _raw_bytes(self, case: dict) -> bytes:
        if "raw_text" in case:
            return case["raw_text"].encode("utf-8")
        if "ok_prefix_count" in case:
            body = {"results": [{}] * case["ok_prefix_count"] + case["tail_entries"]}
            return json.dumps(body).encode("utf-8")
        return json.dumps(case["body"]).encode("utf-8")

    def test_case_1_all_entries_successful(self):
        c = self.matrix["all_success"]
        res = parse_osv_batch_response(c["http_status"], self._raw_bytes(c), c["expected_count"])
        self.assertEqual(res.batch_status, "ok")
        self.assertEqual([i.status for i in res.items], ["ok", "ok"])
        self.assertEqual(res.items[0].vuln_ids, ["GHSA-1"])
        self.assertEqual(res.items[1].vuln_ids, [])

    def test_case_2_one_item_error_does_not_poison_valid_item(self):
        c = self.matrix["one_item_error"]
        res = parse_osv_batch_response(c["http_status"], self._raw_bytes(c), c["expected_count"])
        self.assertEqual(res.batch_status, "ok")
        self.assertEqual(res.items[0].status, "ok")
        self.assertEqual(res.items[0].vuln_ids, ["GHSA-1"])
        self.assertEqual(res.items[1].status, "error")

    def test_case_3_one_item_paginated_preserves_sibling_and_flags_token(self):
        c = self.matrix["one_paginated"]
        res = parse_osv_batch_response(c["http_status"], self._raw_bytes(c), c["expected_count"])
        self.assertEqual(res.batch_status, "ok")
        self.assertEqual(res.items[0].status, "ok")
        self.assertEqual(res.items[1].status, "paginated")
        self.assertEqual(res.items[1].next_page_token, "tok-2")
        self.assertEqual(res.items[1].vuln_ids, ["CVE-2025-1"])

    def test_case_4_fewer_results_than_requested(self):
        c = self.matrix["fewer_results"]
        res = parse_osv_batch_response(c["http_status"], self._raw_bytes(c), c["expected_count"])
        self.assertEqual(res.batch_status, "cardinality_mismatch")
        self.assertEqual(res.items, [])

    def test_case_5_more_results_than_requested(self):
        c = self.matrix["more_results"]
        res = parse_osv_batch_response(c["http_status"], self._raw_bytes(c), c["expected_count"])
        self.assertEqual(res.batch_status, "cardinality_mismatch")
        self.assertEqual(res.items, [])

    def test_case_6_malformed_response(self):
        c = self.matrix["malformed_json"]
        res = parse_osv_batch_response(c["http_status"], self._raw_bytes(c), c["expected_count"])
        self.assertEqual(res.batch_status, "malformed")

    def test_case_7_empty_response(self):
        c = self.matrix["empty_body"]
        res = parse_osv_batch_response(c["http_status"], self._raw_bytes(c), c["expected_count"])
        self.assertEqual(res.batch_status, "malformed")
        empty_arr = parse_osv_batch_response(200, b'{"results": []}', 2)
        self.assertEqual(empty_arr.batch_status, "cardinality_mismatch")

    def test_case_8_mixed_100_batch_retains_98_valid_items(self):
        c = self.matrix["mixed_100_batch"]
        res = parse_osv_batch_response(c["http_status"], self._raw_bytes(c), c["expected_count"])
        self.assertEqual(res.batch_status, "ok")
        self.assertEqual(sum(1 for i in res.items if i.status == "ok"), 98)
        self.assertEqual(res.items[98].status, "paginated")
        self.assertEqual(res.items[99].status, "error")


if __name__ == "__main__":
    unittest.main()
