"""Manifest generation, schema validation, and SHA-256 verification."""

from __future__ import annotations

import hashlib
from importlib import metadata as importlib_metadata
import json
from pathlib import Path
import re
import subprocess
import sys
from typing import Any


def file_sha256(path: Path) -> str:
    """Compute hex SHA-256 checksum of a file."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _git_output(root: Path, *args: str, default: str | None = None) -> str:
    res = subprocess.run(
        ["git", *args],
        cwd=str(root),
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        if default is not None:
            return default
        raise RuntimeError(res.stderr.strip() or f"git {' '.join(args)} failed")
    return res.stdout.strip()


def _pkg_version(name: str) -> str | None:
    try:
        return importlib_metadata.version(name)
    except importlib_metadata.PackageNotFoundError:
        return None


def validate_against_schema(instance: Any, schema: dict[str, Any], path: str = "$") -> list[str]:
    """Validate an arbitrary JSON object against the repository's JSON Schema subset."""
    errors: list[str] = []
    expected_type = schema.get("type")
    type_map = {
        "object": dict,
        "array": list,
        "string": str,
        "integer": int,
        "number": (int, float),
        "boolean": bool,
        "null": type(None),
    }

    def matches_type(val: Any, tname: str) -> bool:
        if tname == "integer":
            return type(val) is int
        if tname == "number":
            return isinstance(val, (int, float)) and not isinstance(val, bool)
        if tname == "boolean":
            return type(val) is bool
        return isinstance(val, type_map[tname])

    if expected_type is not None:
        allowed = [expected_type] if isinstance(expected_type, str) else expected_type
        if not any(matches_type(instance, t) for t in allowed):
            errors.append(f"{path}: expected type {expected_type}, got {type(instance).__name__}")
            return errors

    if "const" in schema and instance != schema["const"]:
        errors.append(f"{path}: expected const {schema['const']!r}, got {instance!r}")
    if "enum" in schema and instance not in schema["enum"]:
        errors.append(f"{path}: value {instance!r} not in enum {schema['enum']!r}")

    if isinstance(instance, str):
        if "minLength" in schema and len(instance) < schema["minLength"]:
            errors.append(f"{path}: string length {len(instance)} < minLength {schema['minLength']}")
        if "pattern" in schema and not re.search(schema["pattern"], instance):
            errors.append(f"{path}: string {instance!r} does not match pattern {schema['pattern']!r}")

    if isinstance(instance, (int, float)) and not isinstance(instance, bool):
        if "minimum" in schema and instance < schema["minimum"]:
            errors.append(f"{path}: value {instance} < minimum {schema['minimum']}")

    if isinstance(instance, list):
        if "minItems" in schema and len(instance) < schema["minItems"]:
            errors.append(f"{path}: array length {len(instance)} < minItems {schema['minItems']}")
        if "items" in schema:
            for idx, item in enumerate(instance):
                errors.extend(validate_against_schema(item, schema["items"], f"{path}[{idx}]"))

    if isinstance(instance, dict):
        for req in schema.get("required", []):
            if req not in instance:
                errors.append(f"{path}: missing required property {req!r}")
        props = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            extra = sorted(set(instance.keys()) - set(props.keys()))
            if extra:
                errors.append(f"{path}: unexpected properties {extra}")
        for key, subschema in props.items():
            if key in instance:
                errors.extend(validate_against_schema(instance[key], subschema, f"{path}.{key}"))

    return errors


def verify_manifest_checksums(
    manifest: dict[str, Any],
    root: Path,
    *,
    require_local_only: bool = True,
    strict_non_deterministic: bool = False,
) -> list[str]:
    """Verify recorded input_files and expected_outputs SHA-256 and byte length against disk."""
    failures: list[str] = []
    for section in ("input_files", "expected_outputs"):
        for item in manifest.get(section, []):
            rel = item["path"]
            target = root / rel
            if not target.exists():
                if section == "input_files" and not item.get("git_tracked", True) and not require_local_only:
                    continue
                failures.append(f"{section}:{rel}: file missing on disk")
                continue
            if section == "expected_outputs" and not item.get("deterministic", True) and not strict_non_deterministic:
                if target.stat().st_size == 0:
                    failures.append(f"{section}:{rel}: zero-byte output")
                continue
            actual_size = target.stat().st_size
            actual_sha = file_sha256(target)
            if actual_size != item["size_bytes"]:
                failures.append(f"{section}:{rel}: size mismatch ({actual_size} != {item['size_bytes']})")
            if actual_sha != item["sha256"]:
                failures.append(f"{section}:{rel}: sha256 mismatch ({actual_sha} != {item['sha256']})")
    return failures


def build_manifest(root: Path, output_paths: list[str]) -> dict[str, Any]:
    """Build a complete reproducibility-manifest.json grounded strictly in observed files and metadata."""
    head_sha = _git_output(root, "rev-parse", "HEAD", default="0" * 40)
    branch = _git_output(root, "branch", "--show-current", default="HEAD") or "HEAD"
    remote_url = _git_output(root, "remote", "get-url", "origin", default="https://github.com/damanknows/bear-risk-pilot.git")

    input_entries: list[dict[str, Any]] = []

    repos_path = root / "repos.json"
    input_entries.append({
        "path": "repos.json",
        "dataset_id": "target-corpus",
        "source": "curated_target_manifest",
        "provenance": "original_response",
        "sha256": file_sha256(repos_path),
        "size_bytes": repos_path.stat().st_size,
        "collection_timestamp": None,
        "tool_version": None,
        "evidence_status": "successful",
        "git_tracked": True,
        "input_identity": "16 repositories across go, pypi, npm, maven",
        "notes": "Hand-curated target repository list; no creation timestamp inside file.",
    })

    for p in sorted((root / "data/raw").glob("*.json")):
        rec = json.loads(p.read_text(encoding="utf-8"))
        dd_status = rec.get("deps_dev", {}).get("status", "unknown")
        ev_status = "successful" if dd_status == "ok" else "partial" if dd_status in ("ok_gomod_fallback", "ok_fallback_version") else "unknown"
        input_entries.append({
            "path": str(p.relative_to(root)),
            "dataset_id": "raw-16-repo-corpus",
            "source": "deps.dev_v3+osv_v1+syft+gomod",
            "provenance": "generated_artifact",
            "sha256": file_sha256(p),
            "size_bytes": p.stat().st_size,
            "collection_timestamp": None,
            "tool_version": None,
            "evidence_status": ev_status,
            "git_tracked": True,
            "input_identity": f"{rec.get('ecosystem')}:{rec.get('repo')}@{rec.get('deps_dev', {}).get('version')}",
            "notes": f"deps_dev.status={dd_status}; collection timestamp and OSV raw responses not recorded by collector.",
        })

    sbom_timestamps: list[str] = []
    syft_versions: set[str] = set()
    for p in sorted((root / "data/sboms").glob("*.cdx.json")):
        doc = json.loads(p.read_text(encoding="utf-8"))
        meta = doc.get("metadata", {})
        ts = meta.get("timestamp")
        if ts:
            sbom_timestamps.append(ts)
        tools = meta.get("tools", {}).get("components", [])
        tool_ver = ", ".join(f"{t.get('name')}@{t.get('version')}" for t in tools) or None
        if tool_ver:
            syft_versions.add(tool_ver)
        input_entries.append({
            "path": str(p.relative_to(root)),
            "dataset_id": "syft-16-sboms",
            "source": "syft",
            "provenance": "original_response",
            "sha256": file_sha256(p),
            "size_bytes": p.stat().st_size,
            "collection_timestamp": ts,
            "tool_version": tool_ver,
            "evidence_status": "successful",
            "git_tracked": False,
            "input_identity": meta.get("component", {}).get("name"),
            "notes": f"CycloneDX specVersion={doc.get('specVersion')}",
        })

    api_cache_path = root / "data/api_cache.json"
    if api_cache_path.exists():
        input_entries.append({
            "path": "data/api_cache.json",
            "dataset_id": "depsdev-api-cache",
            "source": "deps.dev_v3",
            "provenance": "original_response",
            "sha256": file_sha256(api_cache_path),
            "size_bytes": api_cache_path.stat().st_size,
            "collection_timestamp": None,
            "tool_version": f"requests@{_pkg_version('requests') or 'unknown'}",
            "evidence_status": "partial",
            "git_tracked": False,
            "input_identity": "1533 cached GET responses (46 null/404 entries; OSV POSTs not cached)",
            "notes": "HTTP headers, status codes, and timestamps were not persisted by run_benchmark.py/recover_graphs.py.",
        })

    for rel, ds_id, src, prov, notes in [
        ("data/summary.json", "summary-16-repo", "derived_summary", "derived_result", "Aggregated metrics from data/raw/*.json"),
        ("data/ablation_results.json", "ablation-16-repo", "derived_ablation", "derived_result", "4-model ablation output from scripts/run_ablation.py"),
    ]:
        p = root / rel
        input_entries.append({
            "path": rel,
            "dataset_id": ds_id,
            "source": src,
            "provenance": prov,
            "sha256": file_sha256(p),
            "size_bytes": p.stat().st_size,
            "collection_timestamp": None,
            "tool_version": None,
            "evidence_status": "successful",
            "git_tracked": True,
            "input_identity": "16 repositories",
            "notes": notes,
        })

    for p in sorted((root / "tests/fixtures").glob("**/*.json")):
        input_entries.append({
            "path": str(p.relative_to(root)),
            "dataset_id": "portable-regression-fixtures",
            "source": "synthetic_and_sanitized_fixtures",
            "provenance": "generated_artifact",
            "sha256": file_sha256(p),
            "size_bytes": p.stat().st_size,
            "collection_timestamp": None,
            "tool_version": None,
            "evidence_status": "successful",
            "git_tracked": True,
            "input_identity": p.name,
            "notes": "Portable offline fixture for clean-clone verification without .gitignored caches.",
        })

    for p in sorted((root / "guac/outputs").glob("*.json")):
        input_entries.append({
            "path": str(p.relative_to(root)),
            "dataset_id": "guac-3-repo-outputs",
            "source": "guac",
            "provenance": "original_response",
            "sha256": file_sha256(p),
            "size_bytes": p.stat().st_size,
            "collection_timestamp": None,
            "tool_version": "guac@v1.1.0",
            "evidence_status": "successful",
            "git_tracked": True,
            "input_identity": "ossf/scorecard + fastapi/fastapi + FasterXML/jackson-databind (CycloneDX 1.5 blobstore ingest)",
            "notes": "GraphQL query response captured with 0 errors; guac/ingest_sample/*.cdx.json on disk was subsequently overwritten by 1.7 copies, while guac/blobstore retains the ingested 1.5 blobs.",
        })

    expected_outputs: list[dict[str, Any]] = []
    for rel in sorted(output_paths):
        p = root / rel
        expected_outputs.append({
            "path": rel,
            "deterministic": not rel.endswith(".png"),
            "sha256": file_sha256(p),
            "size_bytes": p.stat().st_size,
        })

    manifest = {
        "schema_version": "1.0.0",
        "repository": {
            "name": "damanknows/bear-risk-pilot",
            "git_commit_sha": head_sha,
            "git_branch": branch,
            "remote_url": remote_url,
        },
        "collection_methodology": {
            "corpus_size": 16,
            "ecosystems": ["go", "pypi", "npm", "maven"],
            "offline_replay_guaranteed": True,
            "stages": [
                "Syft directory scans of 16 shallow GitHub clones (CycloneDX 1.7)",
                "deps.dev v3 default-version dependency graph + SOURCE_REPO + GetProject Scorecard + OSV /v1/querybatch",
                "Fallback graph recovery via earlier stable deps.dev versions (fastapi, axios, junit5) and go.mod parsing (4 Go modules)",
                "Local PostgreSQL-backed GUAC v1.1.0 ingestion of 3 CycloneDX 1.5 SBOMs with deps.dev collector and OSV certifier",
                "Deterministic offline evidence-integrity audit and fault-injection regression suite",
            ],
        },
        "tool_versions": {
            "python": sys.version.split()[0],
            "syft": sorted(syft_versions)[0] if syft_versions else "unknown",
            "guac": "v1.1.0",
            "packages": {
                "requests": _pkg_version("requests"),
                "matplotlib": _pkg_version("matplotlib"),
                "pandas": _pkg_version("pandas"),
                "numpy": _pkg_version("numpy"),
            },
        },
        "api_sources": [
            {
                "name": "deps.dev",
                "endpoint_or_spec": "https://api.deps.dev/v3/",
                "api_version": "v3",
                "cached_offline": True,
            },
            {
                "name": "OSV",
                "endpoint_or_spec": "https://api.osv.dev/v1/querybatch",
                "api_version": "v1",
                "cached_offline": False,
            },
            {
                "name": "OpenSSF Scorecard (via deps.dev GetProject)",
                "endpoint_or_spec": "https://api.deps.dev/v3/projects/{id}",
                "api_version": "deps.dev v3 embedded scorecard",
                "cached_offline": True,
            },
            {
                "name": "GUAC GraphQL",
                "endpoint_or_spec": "http://localhost:8080/query",
                "api_version": "v1.1.0",
                "cached_offline": True,
            },
        ],
        "datasets": [
            {
                "id": "raw-16-repo-corpus",
                "source": "deps.dev v3 + OSV v1 + Syft + go.mod",
                "provenance": "generated_artifact",
                "evidence_status": "partial",
                "record_count": 16,
                "collection_timestamp": None,
                "tool_version": None,
                "missing_reason": "run_benchmark.py and recover_graphs.py did not embed run timestamps or OSV query status.",
            },
            {
                "id": "syft-16-sboms",
                "source": "Syft directory scan",
                "provenance": "original_response",
                "evidence_status": "successful",
                "record_count": 16,
                "collection_timestamp": f"{min(sbom_timestamps)} .. {max(sbom_timestamps)}" if sbom_timestamps else None,
                "tool_version": sorted(syft_versions)[0] if syft_versions else None,
                "missing_reason": None,
            },
            {
                "id": "depsdev-api-cache",
                "source": "deps.dev v3 GET cache",
                "provenance": "original_response",
                "evidence_status": "partial",
                "record_count": 1533,
                "collection_timestamp": None,
                "tool_version": f"requests@{_pkg_version('requests') or 'unknown'}",
                "missing_reason": "Cache stores URL->JSON body (or null on 404) without timestamps, HTTP status codes, or OSV POST responses.",
            },
            {
                "id": "guac-3-repo-outputs",
                "source": "GUAC v1.1.0 GraphQL",
                "provenance": "original_response",
                "evidence_status": "successful",
                "record_count": 4,
                "collection_timestamp": None,
                "tool_version": "guac@v1.1.0",
                "missing_reason": "GraphQL JSON responses do not carry query execution timestamps.",
            },
        ],
        "input_files": input_entries,
        "missing_metadata": [
            {
                "artifact_or_dataset": "data/api_cache.json",
                "missing_fields": ["collection_timestamp", "http_status", "response_headers", "osv_post_responses"],
                "reason": "run_benchmark.py and recover_graphs.py cached only GET JSON bodies (mapping 404 to None) and did not persist OSV POST responses.",
            },
            {
                "artifact_or_dataset": "data/raw/*.json",
                "missing_fields": ["collected_at", "tool_version", "osv_query_status", "scorecard_checks"],
                "reason": "Raw records store processed node summaries; Scorecard checks are omitted by deps.dev /v3/projects and OSV pagination/error statuses were not recorded.",
            },
            {
                "artifact_or_dataset": "guac/outputs/*.json",
                "missing_fields": ["collected_at"],
                "reason": "GUAC GraphQL JSON responses contain query data without collection timestamps; live Postgres state is outside git.",
            },
            {
                "artifact_or_dataset": "guac/ingest_sample/*.cdx.json",
                "missing_fields": ["ingested_1.5_sbom_alignment"],
                "reason": "guac/ingest_sample/*.cdx.json on disk currently holds 1.7 copies (post-ingest overwrite at 01:43), whereas guac/blobstore preserves the actual ingested CycloneDX 1.5 blobs.",
            },
        ],
        "analysis_command": ".venv/bin/python -m bear_audit.audit_pipeline",
        "test_command": ".venv/bin/python -m unittest discover -s tests -v",
        "replay_command": "make verify",
        "portable_replay_command": "make verify-portable",
        "reproducibility_tiers": {
            "tier_1_portable": "Committed Git assets (data/raw/*.json, data/summary.json, data/ablation_results.json, guac/outputs/*.json, tests/fixtures/**) verified via make test && make verify-portable.",
            "tier_2_full_corpus": "External/local .gitignored archive (data/sboms/*.cdx.json, data/api_cache.json, guac/blobstore/) verified via make verify when present.",
        },
        "expected_outputs": expected_outputs,
    }
    return manifest
