"""Manifest schema validation, SHA-256 verification, ablation bounds, and portable replay tests."""

import json
import unittest

from bear_audit.audit_pipeline import ROOT, run_audit
from bear_audit.manifest import validate_against_schema, verify_manifest_checksums
from scripts.run_ablation import evaluate_repo


class TestManifestAndReplay(unittest.TestCase):
    def test_manifest_validates_against_schema_and_portable_checksums(self):
        manifest = json.loads((ROOT / "reproducibility-manifest.json").read_text(encoding="utf-8"))
        schema = json.loads((ROOT / "reproducibility-manifest.schema.json").read_text(encoding="utf-8"))
        self.assertEqual(validate_against_schema(manifest, schema), [])
        self.assertEqual(verify_manifest_checksums(manifest, ROOT, require_local_only=False), [])
        if (ROOT / "data/sboms").exists() and (ROOT / "data/api_cache.json").exists():
            self.assertEqual(verify_manifest_checksums(manifest, ROOT, require_local_only=True), [])

    def test_schema_validator_rejects_missing_required_field(self):
        manifest = json.loads((ROOT / "reproducibility-manifest.json").read_text(encoding="utf-8"))
        schema = json.loads((ROOT / "reproducibility-manifest.schema.json").read_text(encoding="utf-8"))
        broken = dict(manifest)
        broken.pop("analysis_command")
        errors = validate_against_schema(broken, schema)
        self.assertTrue(any("analysis_command" in e for e in errors))

    def test_offline_portable_replay_is_byte_for_byte_deterministic(self):
        first = run_audit(ROOT, portable_only=True)
        second = run_audit(ROOT, portable_only=True)
        self.assertEqual(first["portable_summary_sha256"], second["portable_summary_sha256"])
        self.assertEqual(first["schema_errors"], 0)
        self.assertEqual(first["checksum_errors"], 0)

    def test_ablation_coverage_bounds_l_and_u_on_committed_raw_records(self):
        axios = json.loads((ROOT / "data/raw/axios__axios.json").read_text(encoding="utf-8"))
        ax_res = evaluate_repo(axios)
        self.assertEqual(ax_res["model_d_lower_bound"], 3.38)
        self.assertEqual(ax_res["model_d_upper_bound"], 4.81)
        self.assertEqual(ax_res["model_d_confidence"], "LOW_CONFIDENCE")

        reqs = json.loads((ROOT / "data/raw/psf__requests.json").read_text(encoding="utf-8"))
        rq_res = evaluate_repo(reqs)
        self.assertEqual(rq_res["model_d_lower_bound"], 5.85)
        self.assertEqual(rq_res["model_d_upper_bound"], 8.35)
        self.assertEqual(rq_res["model_d_confidence"], "LOW_CONFIDENCE")


if __name__ == "__main__":
    unittest.main()
