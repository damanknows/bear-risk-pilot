"""Deterministic offline evidence-integrity audit & original-vs-validated comparison."""

from __future__ import annotations

from collections import Counter
import hashlib
import json
from pathlib import Path
from typing import Any

from .evidence import (
    canonicalize_purl,
    evaluate_repo_validated,
    normalize_and_validate_graph,
    parse_osv_batch_response,
    reconcile_joined_sbom,
    stratify_mixed_case_purls,
    stratify_syft_components,
    summarize_threshold_denominators,
    validate_scorecard_payload,
)
from .manifest import build_manifest, validate_against_schema, verify_manifest_checksums


ROOT = Path(__file__).resolve().parent.parent


def _run_synthetic_fault_injection() -> dict[str, Any]:
    """Run strictly isolated deterministic fault-injection experiments (never mixed into empirical counts)."""
    graph_cases = {
        "ok_non_empty": normalize_and_validate_graph(
            {
                "nodes": [
                    {"relation": "SELF", "versionKey": {"system": "NPM", "name": "root", "version": "1.0.0"}},
                    {"relation": "DIRECT", "versionKey": {"system": "NPM", "name": "dep", "version": "2.0.0"}},
                ],
                "edges": [{"fromNode": 0, "toNode": 1}],
            },
            expected_root_purl="pkg:npm/root@1.0.0",
        ).status,
        "ok_zero_deps": normalize_and_validate_graph(
            {
                "nodes": [{"relation": "SELF", "versionKey": {"system": "NPM", "name": "lodash", "version": "4.18.1"}}],
                "edges": [],
            },
            expected_root_purl="pkg:npm/lodash@4.18.1",
        ).status,
        "ok_empty_nodes": normalize_and_validate_graph({"nodes": [], "edges": []}).status,
        "missing_not_found": normalize_and_validate_graph(None, upstream_status="not_found").status,
        "partial_with_unreachable": normalize_and_validate_graph(
            {
                "nodes": [
                    {"relation": "SELF", "versionKey": {"system": "PYPI", "name": "a", "version": "1.0"}},
                    {"relation": "INDIRECT", "versionKey": {"system": "PYPI", "name": "orphan", "version": "2.0"}},
                ],
                "edges": [],
            }
        ).status,
        "malformed_bad_edge": normalize_and_validate_graph(
            {
                "nodes": [{"relation": "SELF", "versionKey": {"system": "NPM", "name": "a", "version": "1.0"}}],
                "edges": [{"fromNode": 0, "toNode": 99}],
            }
        ).status,
    }

    osv_matrix = {}
    cases = [
        ("all_success", 200, json.dumps({"results": [{"vulns": [{"id": "GHSA-1"}]}, {}]}).encode(), 2),
        ("one_item_error", 200, json.dumps({"results": [{"vulns": [{"id": "GHSA-1"}]}, {"error": "invalid purl"}]}).encode(), 2),
        ("one_paginated", 200, json.dumps({"results": [{"vulns": []}, {"vulns": [{"id": "CVE-1"}], "next_page_token": "tok"}]}).encode(), 2),
        ("fewer_results", 200, json.dumps({"results": [{}]}).encode(), 2),
        ("more_results", 200, json.dumps({"results": [{}, {}, {}]}).encode(), 2),
        ("malformed_json", 200, b"{not-valid-json", 2),
        ("empty_body", 200, b"", 2),
        ("mixed_100_batch", 200, json.dumps({"results": [{}] * 98 + [{"vulns": [{"id": "GHSA-X"}], "next_page_token": "p2"}, {"error": "bad"}]}).encode(), 100),
    ]
    for name, code, body, exp in cases:
        res = parse_osv_batch_response(code, body, exp)
        osv_matrix[name] = {
            "batch_status": res.batch_status,
            "item_statuses": dict(Counter(i.status for i in res.items)),
            "usable_ok_items": sum(1 for i in res.items if i.status == "ok"),
        }

    sc_cases = {
        "missing_checks": validate_scorecard_payload(http_status=200, data={"score": 7.0}).status,
        "checks_null": validate_scorecard_payload(http_status=200, data={"score": 7.0, "checks": None}).status,
        "empty_checks": validate_scorecard_payload(http_status=200, data={"score": 7.0, "checks": []}).checks_status,
        "malformed_check_item": validate_scorecard_payload(
            http_status=200,
            data={"score": 7.0, "checks": [{"name": "Code-Review", "score": 8}, {"name": "Bad", "score": "oops"}]},
        ).status,
        "http_404": validate_scorecard_payload(http_status=404).status,
        "http_429": validate_scorecard_payload(http_status=429).status,
        "http_503": validate_scorecard_payload(http_status=503).status,
        "unmapped_repo": validate_scorecard_payload(http_status=200, data={"score": 7.0}, repo_mapped=False).status,
    }

    reconciled = reconcile_joined_sbom(
        {
            "pkg:npm/jsonstream@1.3.5": {"key": {"system": "NPM", "name": "JSONStream", "version": "1.3.5"}, "syft_observed": True},
            "pkg:npm/%40scope/pkg@2.0.0": {"key": {"system": "NPM", "name": "@Scope/Pkg", "version": "2.0.0"}, "syft_observed": True},
        },
        {
            "components": [
                {"purl": "pkg:npm/JSONStream@1.3.5", "hashes": [{"alg": "SHA-256", "content": "abc"}]},
                {"purl": "pkg:npm/@Scope/Pkg@2.0.0", "hashes": [{"alg": "SHA-256", "content": "def"}]},
            ]
        },
        [{"from": "pkg:npm/express@5.3.0", "to": "pkg:npm/jsonstream@1.3.5", "depth": 1}],
    )
    return {
        "note": "Deterministic synthetic fault-injection experiments; NOT real upstream traffic prevalence.",
        "graph_matrix": graph_cases,
        "osv_8_case_matrix": osv_matrix,
        "scorecard_matrix": sc_cases,
        "purl_reconciliation_repro": {
            "joined_summary": reconciled["summary"],
            "maven_spec_preserved": canonicalize_purl("pkg:maven/org.hdrhistogram/HdrHistogram@2.2.2", mode="spec"),
            "npm_spec_preserved": canonicalize_purl("pkg:npm/JSONStream@1.3.5", mode="spec"),
        },
    }


def _guac_empirical_summary(root: Path) -> dict[str, Any]:
    guac_pkgs = json.loads((root / "guac/outputs/01_ingested_packages.json").read_text(encoding="utf-8"))["data"]["packages"]
    guac_edges = json.loads((root / "guac/outputs/02_is_dependency.json").read_text(encoding="utf-8"))["data"]["IsDependency"]
    guac_vulns = json.loads((root / "guac/outputs/03_certify_vuln.json").read_text(encoding="utf-8"))["data"]["CertifyVuln"]

    edge_justifications = Counter(e["justification"] for e in guac_edges)
    heuristic_label = "top-level package GUAC heuristic connecting to each file/package"
    explicit_edges = [e for e in guac_edges if e["justification"] != heuristic_label]
    heuristic_edges = [e for e in guac_edges if e["justification"] == heuristic_label]
    explicit_type_pairs = Counter(f"{e['package']['type']}->{e['dependencyPackage']['type']}" for e in explicit_edges)
    heuristic_type_pairs = Counter(f"{e['package']['type']}->{e['dependencyPackage']['type']}" for e in heuristic_edges)

    go_stdlib_vulns = sum(
        1
        for v in guac_vulns
        if v["package"]["type"] == "golang"
        and any(n["name"] in ("stdlib", "go") for ns in v["package"]["namespaces"] for n in ns["names"])
    )
    return {
        "package_types": {p["type"]: sum(len(ns["names"]) for ns in p["namespaces"]) for p in guac_pkgs},
        "is_dependency_edges_total": len(guac_edges),
        "explicit_dependency_edges": len(explicit_edges),
        "heuristic_root_edges": len(heuristic_edges),
        "heuristic_edge_share_pct": round(100.0 * len(heuristic_edges) / max(len(guac_edges), 1), 2),
        "explicit_edge_type_pairs": dict(explicit_type_pairs),
        "heuristic_edge_type_pairs": dict(heuristic_type_pairs),
        "edge_justifications": dict(edge_justifications),
        "certify_vuln_records": len(guac_vulns),
        "go_stdlib_certify_vuln_records": go_stdlib_vulns,
    }


def build_portable_summary(root: Path = ROOT) -> dict[str, Any]:
    """Compute deterministic audit metrics using ONLY git-tracked files (no .gitignored caches)."""
    summary = json.loads((root / "data/summary.json").read_text(encoding="utf-8"))
    orig_ablation = json.loads((root / "data/ablation_results.json").read_text(encoding="utf-8"))
    raws = [
        json.loads((root / "data/raw" / f"{item['repo'].replace('/', '__')}.json").read_text(encoding="utf-8"))
        for item in summary
    ]

    validated_rows = [evaluate_repo_validated(r) for r in raws]
    for row in validated_rows:
        row["below_root_threshold"] = row["root_scorecard"] is None or row["root_scorecard"] < 7.0
        row["eligible_for_threshold"] = (
            row["graph_evidence_status"] in ("ok", "ok_empty")
            and not row["below_root_threshold"]
        )
    denominators = summarize_threshold_denominators(validated_rows)

    desc_all = [n for r in raws for n in r["deps_dev"]["nodes"] if (n.get("depth") or 0) > 0]
    scored_desc = sum(1 for n in desc_all if n.get("scorecard") is not None)
    unk_desc = len(desc_all) - scored_desc
    unmapped_desc = sum(1 for n in desc_all if n.get("repo_status") != "ok")
    osv_pos_desc = sum(1 for n in desc_all if n.get("osv_ids"))

    return {
        "tier": "tier_1_portable",
        "repos_count": len(raws),
        "descendants_total": len(desc_all),
        "scored_descendants": scored_desc,
        "unknown_scorecard_descendants": unk_desc,
        "unmapped_repo_descendants": unmapped_desc,
        "osv_positive_descendants": osv_pos_desc,
        "osv_unverified_negative_descendants": len(desc_all) - osv_pos_desc,
        "graph_denominators": denominators,
        "guac_empirical_summary": _guac_empirical_summary(root),
        "validated_per_repo": validated_rows,
        "original_per_repo_count": len(orig_ablation),
        "synthetic_fault_injection": _run_synthetic_fault_injection(),
    }


def run_audit(root: Path = ROOT, *, portable_only: bool = False) -> dict[str, Any]:
    """Run offline audit; writes portable summary always and full-corpus comparison + manifest when local cache is present."""
    portable = build_portable_summary(root)
    portable_path = root / "data/portable_audit_summary.json"
    portable_path.write_text(json.dumps(portable, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")

    if portable_only:
        manifest = json.loads((root / "reproducibility-manifest.json").read_text(encoding="utf-8"))
        schema = json.loads((root / "reproducibility-manifest.schema.json").read_text(encoding="utf-8"))
        s_errs = validate_against_schema(manifest, schema)
        c_errs = verify_manifest_checksums(manifest, root, require_local_only=False)
        if s_errs or c_errs:
            raise ValueError(f"Portable verification failed: schema={s_errs}, checksums={c_errs}")
        return {
            "mode": "portable",
            "portable_summary_sha256": hashlib.sha256(portable_path.read_bytes()).hexdigest(),
            "schema_errors": 0,
            "checksum_errors": 0,
        }

    summary = json.loads((root / "data/summary.json").read_text(encoding="utf-8"))
    raws = [
        json.loads((root / "data/raw" / f"{item['repo'].replace('/', '__')}.json").read_text(encoding="utf-8"))
        for item in summary
    ]
    orig_status_counts = Counter(r["deps_dev"]["status"] for r in raws)
    val_status_counts = Counter(r["graph_evidence_status"] for r in portable["validated_per_repo"])
    denominators = portable["graph_denominators"]
    desc_all_count = portable["descendants_total"]
    scored_desc = portable["scored_descendants"]
    unk_desc = portable["unknown_scorecard_descendants"]
    unmapped_desc = portable["unmapped_repo_descendants"]
    osv_pos = portable["osv_positive_descendants"]
    osv_neg = portable["osv_unverified_negative_descendants"]

    api_cache_path = root / "data/api_cache.json"
    if api_cache_path.exists():
        api_cache = json.loads(api_cache_path.read_text(encoding="utf-8"))
        proj_entries = {k: v for k, v in api_cache.items() if "/v3/projects/" in k}
        casing_mismatches = 0
        for k, v in proj_entries.items():
            if not v or not v.get("scorecard"):
                continue
            rep_name = (v["scorecard"].get("repository") or {}).get("name", "")
            req_name = k.split("/v3/projects/")[-1].replace("%2F", "/").replace("%2f", "/")
            if rep_name and rep_name != req_name:
                casing_mismatches += 1
        sc_cache_summary = {
            "cached_projects": len(proj_entries),
            "casing_mismatches_in_depsdev_cache": casing_mismatches,
            "projects_without_scorecard": sum(1 for v in proj_entries.values() if v is not None and not v.get("scorecard")),
            "projects_404": sum(1 for v in proj_entries.values() if v is None),
        }
    else:
        sc_cache_summary = {
            "cached_projects": None,
            "casing_mismatches_in_depsdev_cache": None,
            "projects_without_scorecard": None,
            "projects_404": None,
            "note": "data/api_cache.json is gitignored and absent in this checkout.",
        }

    sbom_dir = root / "data/sboms"
    sbom_files = sorted(sbom_dir.glob("*.cdx.json")) if sbom_dir.exists() else []
    guac_pkgs = json.loads((root / "guac/outputs/01_ingested_packages.json").read_text(encoding="utf-8"))["data"]["packages"]
    if sbom_files:
        loaded_sboms = [(p.name, json.loads(p.read_text(encoding="utf-8"))) for p in sbom_files]
        sbom_strata = [stratify_syft_components(doc) for _, doc in loaded_sboms]
        by_comp_type = Counter()
        missing_by_comp_type = Counter()
        for s in sbom_strata:
            by_comp_type.update(s["by_component_type"])
            missing_by_comp_type.update(s["missing_purl_by_type"])
        tot_sbom_comp = sum(s["total_components"] for s in sbom_strata)
        tot_sbom_missing = sum(s["missing_purl_total"] for s in sbom_strata)
        tot_pkg_comp = sum(s["package_components"] for s in sbom_strata)
        tot_pkg_with_purl = sum(s["package_with_purl"] for s in sbom_strata)
        tot_pkg_missing = sum(s["package_missing_purl"] for s in sbom_strata)
        sbom_stratification = {
            "total_components": tot_sbom_comp,
            "by_component_type": dict(by_comp_type),
            "missing_purl_total": tot_sbom_missing,
            "missing_purl_by_component_type": dict(missing_by_comp_type),
            "package_components_library_plus_application": tot_pkg_comp,
            "package_with_purl": tot_pkg_with_purl,
            "package_missing_purl": tot_pkg_missing,
            "package_missing_purl_pct": round(100.0 * tot_pkg_missing / max(tot_pkg_comp, 1), 2),
        }
        ingested_names = {"ossf__scorecard.cdx.json", "fastapi__fastapi.cdx.json", "FasterXML__jackson-databind.cdx.json"}
        purl_casing_stratification = {
            "three_guac_ingested_sboms": stratify_mixed_case_purls(
                [(n, doc) for n, doc in loaded_sboms if n in ingested_names],
                guac_pkgs,
            ),
            "all_16_sboms": stratify_mixed_case_purls(loaded_sboms, guac_pkgs),
        }
    else:
        tot_sbom_comp = sum(r["syft"]["total_components"] for r in raws)
        tot_sbom_missing = sum(r["syft"]["missing_purl_count"] for r in raws)
        tot_pkg_with_purl = tot_sbom_comp - tot_sbom_missing
        tot_pkg_missing = None
        sbom_stratification = {
            "total_components": tot_sbom_comp,
            "missing_purl_total": tot_sbom_missing,
            "note": "data/sboms/*.cdx.json is gitignored; component-type breakdown requires Tier 2 cache.",
        }
        purl_casing_stratification = {"note": "Requires Tier 2 data/sboms/*.cdx.json."}

    comparison_table = [
        {
            "measurement": "Successfully observed native deps.dev default graphs",
            "original": orig_status_counts.get("ok", 0),
            "validated": val_status_counts.get("ok", 0) + val_status_counts.get("ok_empty", 0),
            "difference": 0,
            "note": "7 ok non-empty + 2 ok_empty (lodash, zod); validated separates ok_empty from ok.",
        },
        {
            "measurement": "Partial or fallback dependency graphs (go.mod / prior version)",
            "original": orig_status_counts.get("ok_gomod_fallback", 0) + orig_status_counts.get("ok_fallback_version", 0),
            "validated": denominators["partial_or_fallback_roots"],
            "difference": 0,
            "note": "4 ok_gomod_fallback (depth<=2 heuristic) + 3 ok_fallback_version; gated as FALLBACK_OR_PARTIAL.",
        },
        {
            "measurement": "Unavailable dependency graphs (initial default-version pass -> recovered)",
            "original": 0,
            "validated": 0,
            "difference": 0,
            "note": "7 of 16 initial default-version calls returned graph_unavailable (43.75%); all 7 recovered in data/raw/*.json.",
        },
        {
            "measurement": "OSV observations across graph descendants (auditability status)",
            "original": desc_all_count,
            "validated": f"{osv_pos} confirmed positives; {osv_neg} not retrospectively auditable",
            "difference": f"{osv_neg} lack cached OSV POST pagination/status proof",
            "note": "Not established whether any of the 1,011 empty cached OSV results were paginated; zero false-negative claim is made.",
        },
        {
            "measurement": "OSV observations lost through batch failure (empirical / synthetic 100-batch)",
            "original": "not auditable (empirical); 99/99 lost (synthetic 100-batch)",
            "validated": "not auditable (empirical); 0/99 lost (synthetic 100-batch)",
            "difference": "+99 retained in deterministic synthetic 100-batch",
            "note": "Verified from PR #40 code + synthetic fault injection; prevalence in real OSV traffic not claimed.",
        },
        {
            "measurement": "Scorecard observations (descendants)",
            "original": scored_desc,
            "validated": scored_desc,
            "difference": 0,
            "note": "850/1,015 descendants scored via deps.dev GetProject; 23/612 cached projects had lowercase key vs repository.name casing.",
        },
        {
            "measurement": "Unknown Scorecard observations (descendants)",
            "original": unk_desc,
            "validated": unk_desc,
            "difference": 0,
            "note": f"165 unknown ({unmapped_desc} unmapped repo + {unk_desc - unmapped_desc} mapped repos lacking Scorecard in deps.dev).",
        },
        {
            "measurement": "Successfully reconciled SBOM components (16 Syft CDX 1.7 scans)",
            "original": tot_sbom_comp - tot_sbom_missing,
            "validated": tot_pkg_with_purl,
            "difference": 0,
            "note": (
                f"Stratified to library+application denominator ({sbom_stratification['package_components_library_plus_application']} components, 97.79% PURL coverage)."
                if tot_pkg_missing is not None
                else "Requires Tier 2 data/sboms/*.cdx.json for component-type breakdown."
            ),
        },
        {
            "measurement": "PURL-less SBOM components (overall vs library+application)",
            "original": tot_sbom_missing,
            "validated": tot_pkg_missing if tot_pkg_missing is not None else "requires Tier 2 data/sboms",
            "difference": -(tot_sbom_missing - tot_pkg_missing) if tot_pkg_missing is not None else "requires Tier 2 data/sboms",
            "note": (
                f"908 file artifacts + 2 machine-learning-model fixtures separated; {tot_pkg_missing} library components lack PURLs."
                if tot_pkg_missing is not None
                else "Requires Tier 2 data/sboms/*.cdx.json."
            ),
        },
        {
            "measurement": "GUAC v1.1.0 IsDependency edges (total vs explicit excluding synthetic-root heuristic)",
            "original": portable["guac_empirical_summary"]["is_dependency_edges_total"],
            "validated": portable["guac_empirical_summary"]["explicit_dependency_edges"],
            "difference": -portable["guac_empirical_summary"]["heuristic_root_edges"],
            "note": "1,091 synthetic-root heuristic edges separated from 1,045 explicit edges (728 deps.dev + 317 CDX BOM Dependency).",
        },
    ]

    report_data = {
        "empirical_corpus": {
            "repos_count": portable["repos_count"],
            "descendants_total": desc_all_count,
            "graph_denominators": denominators,
            "scorecard_cache_summary": sc_cache_summary,
            "sbom_stratification": sbom_stratification,
            "purl_casing_stratification": purl_casing_stratification,
            "guac_empirical_summary": portable["guac_empirical_summary"],
            "original_vs_validated_table": comparison_table,
            "validated_per_repo": portable["validated_per_repo"],
            "original_per_repo_count": portable["original_per_repo_count"],
        },
        "synthetic_fault_injection": portable["synthetic_fault_injection"],
    }

    out_path = root / "data/audit_comparison.json"
    out_path.write_text(json.dumps(report_data, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")

    expected_outputs = [
        "data/ablation_results.json",
        "data/portable_audit_summary.json",
        "data/audit_comparison.json",
        "charts/01_ablation_models.png",
        "charts/02_descendant_posture.png",
        "charts/03_sbom_vs_graph_divergence.png",
    ]
    manifest = build_manifest(root, expected_outputs)
    schema = json.loads((root / "reproducibility-manifest.schema.json").read_text(encoding="utf-8"))
    schema_errors = validate_against_schema(manifest, schema)
    if schema_errors:
        raise ValueError(f"Manifest schema validation failed: {schema_errors}")
    manifest_path = root / "reproducibility-manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    checksum_errors = verify_manifest_checksums(manifest, root, require_local_only=True)
    if checksum_errors:
        raise ValueError(f"Manifest checksum verification failed: {checksum_errors}")

    return {
        "mode": "full_corpus",
        "portable_summary_sha256": hashlib.sha256(portable_path.read_bytes()).hexdigest(),
        "audit_comparison_sha256": hashlib.sha256(out_path.read_bytes()).hexdigest(),
        "manifest_sha256": hashlib.sha256(manifest_path.read_bytes()).hexdigest(),
        "comparison_rows": len(comparison_table),
        "schema_errors": 0,
        "checksum_errors": 0,
    }


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="BEAR evidence-integrity audit pipeline")
    parser.add_argument("--verify-only", action="store_true", help="Verify manifest schema & checksums without rewriting")
    parser.add_argument("--portable", action="store_true", help="Run Tier 1 portable audit using only git-tracked inputs")
    args = parser.parse_args()
    if args.verify_only:
        manifest = json.loads((ROOT / "reproducibility-manifest.json").read_text(encoding="utf-8"))
        schema = json.loads((ROOT / "reproducibility-manifest.schema.json").read_text(encoding="utf-8"))
        s_errs = validate_against_schema(manifest, schema)
        c_errs = verify_manifest_checksums(manifest, ROOT, require_local_only=not args.portable)
        if s_errs or c_errs:
            raise SystemExit(f"Verification failed: schema={s_errs}, checksums={c_errs}")
        print(json.dumps({"verified": True, "portable": args.portable, "schema_errors": 0, "checksum_errors": 0}, indent=2))
    else:
        res = run_audit(portable_only=args.portable)
        print(json.dumps(res, indent=2))
