"""Regression tests for ecosystem-specific PURL rules and GUAC/SBOM reconciliation (Hypothesis D)."""

import json
from pathlib import Path
import unittest

from bear_audit.evidence import (
    canonicalize_purl,
    purl_reconciliation_key,
    reconcile_joined_sbom,
    stratify_mixed_case_purls,
    stratify_syft_components,
)


FIXTURES = Path(__file__).resolve().parent / "fixtures" / "purl_guac_cases.json"
PORTABLE_SBOM = Path(__file__).resolve().parent / "fixtures" / "portable_sample" / "sample_sbom.cdx.json"


class TestPurlAndGuacReconciliation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = json.loads(FIXTURES.read_text(encoding="utf-8"))

    def test_ecosystem_specific_purl_canonicalization_preserves_maven_and_npm_case(self):
        self.assertEqual(
            canonicalize_purl("pkg:maven/org.hdrhistogram/HdrHistogram@2.2.2", mode="spec"),
            "pkg:maven/org.hdrhistogram/HdrHistogram@2.2.2",
        )
        self.assertEqual(
            canonicalize_purl("pkg:npm/JSONStream@1.3.5", mode="spec"),
            "pkg:npm/JSONStream@1.3.5",
        )
        self.assertEqual(
            canonicalize_purl("pkg:pypi/typing_extensions@4.12.2", mode="spec"),
            "pkg:pypi/typing-extensions@4.12.2",
        )
        self.assertEqual(
            canonicalize_purl("pkg:golang/github.com/Abirdcfly/dupword@v0.1.8", mode="spec"),
            "pkg:golang/github.com/abirdcfly/dupword@v0.1.8",
        )

    def test_reconcile_joined_sbom_preserves_hashes_and_dependency_types_for_mixed_case_and_scoped_npm(self):
        self.assertEqual(
            purl_reconciliation_key("pkg:npm/JSONStream@1.3.5"),
            purl_reconciliation_key("pkg:npm/jsonstream@1.3.5"),
        )
        self.assertEqual(
            purl_reconciliation_key("pkg:npm/@Scope/Pkg@2.0.0"),
            purl_reconciliation_key("pkg:npm/%40scope/pkg@2.0.0"),
        )
        out = reconcile_joined_sbom(
            self.fixture["dataset_packages"],
            self.fixture["syft_sbom"],
            self.fixture["edges"],
        )
        self.assertEqual(out["summary"]["syft_matched"], 3)
        self.assertEqual(out["summary"]["hashes_preserved"], 3)
        by_ref = {c["bom-ref"]: c for c in out["components"]}
        self.assertEqual(by_ref["pkg:npm/jsonstream@1.3.5"]["purl"], "pkg:npm/JSONStream@1.3.5")
        self.assertEqual(by_ref["pkg:npm/jsonstream@1.3.5"]["hashes"][0]["content"], "aaa")
        props = {p["name"]: p["value"] for p in by_ref["pkg:npm/%40scope/pkg@2.0.0"]["properties"]}
        self.assertEqual(props["bear:syft-purl"], "pkg:npm/@Scope/Pkg@2.0.0")
        self.assertEqual(out["dependencies"][0]["bear:edgeTypes"][0]["dependencyType"], "DIRECT")
        self.assertEqual(out["dependencies"][1]["bear:edgeTypes"][0]["dependencyType"], "INDIRECT")

    def test_stratify_syft_components_uses_library_plus_application_denominator(self):
        st = stratify_syft_components(self.fixture["syft_sbom"])
        self.assertEqual(st["total_components"], 5)
        self.assertEqual(st["missing_purl_total"], 2)
        self.assertEqual(st["package_components"], 4)
        self.assertEqual(st["package_missing_purl"], 1)

        portable_doc = json.loads(PORTABLE_SBOM.read_text(encoding="utf-8"))
        pst = stratify_syft_components(portable_doc)
        self.assertEqual(pst["total_components"], 9)
        self.assertEqual(pst["by_component_type"], {"library": 6, "application": 1, "file": 1, "machine-learning-model": 1})
        # Denominator is library (6) + application (1) = 7, excluding both file and machine-learning-model
        self.assertEqual(pst["package_components"], 7)
        self.assertEqual(pst["package_missing_purl"], 1)

    def test_stratify_mixed_case_purls_distinguishes_maven_npm_from_golang_github(self):
        portable_doc = json.loads(PORTABLE_SBOM.read_text(encoding="utf-8"))
        guac_sample = [
            {
                "type": "golang",
                "namespaces": [{"namespace": "github.com/abirdcfly", "names": [{"name": "dupword"}]}],
            },
            {
                "type": "github",
                "namespaces": [{"namespace": "codspeedhq", "names": [{"name": "action"}]}],
            },
            {
                "type": "maven",
                "namespaces": [{"namespace": "org.hdrhistogram", "names": [{"name": "hdrhistogram"}]}],
            },
        ]
        res = stratify_mixed_case_purls([("sample_sbom.cdx.json", portable_doc)], guac_sample)
        self.assertEqual(res["by_ecosystem_occurrences"], {"maven": 2, "golang": 1, "github": 1, "npm": 1})
        by_purl = {e["original_purl"]: e for e in res["examples"]}
        self.assertEqual(by_purl["pkg:maven/org.hdrhistogram/HdrHistogram@2.2.2"]["classification"], "case_sensitive_identity_risk")
        self.assertEqual(by_purl["pkg:npm/JSONStream@1.3.5"]["classification"], "case_sensitive_identity_risk")
        self.assertEqual(by_purl["pkg:maven/tools.jackson.core/jackson-databind@3.4.0-SNAPSHOT"]["classification"], "version_only_mixed_case")
        self.assertEqual(by_purl["pkg:golang/github.com/Abirdcfly/dupword@v0.1.8"]["classification"], "spec_normalized_lowercase")
        self.assertEqual(by_purl["pkg:github/CodSpeedHQ/action@v5.8.0"]["classification"], "spec_normalized_lowercase")


if __name__ == "__main__":
    unittest.main()
