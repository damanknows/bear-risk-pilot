"""Core evidence-integrity validators and reconciliation helpers for BEAR audits."""

from __future__ import annotations

from collections import Counter, deque
from dataclasses import dataclass, field
import copy
import json
import math
import re
from typing import Any
from urllib.parse import quote, unquote


OSV_PENALTY = 1.5
LOW_CONFIDENCE_UNKNOWN_PCT = 20.0


@dataclass(frozen=True)
class GraphValidationResult:
    """Result of validating a dependency graph response."""

    status: str  # ok, ok_empty, partial, unavailable, malformed
    root_purl: str | None
    nodes: list[dict[str, Any]]
    edges: list[dict[str, Any]]
    errors: list[str] = field(default_factory=list)
    unreachable_count: int = 0


@dataclass(frozen=True)
class OsvItemResult:
    """Isolated status for a single entry inside an OSV querybatch response."""

    index: int
    status: str  # ok, paginated, error, malformed
    vuln_ids: list[str] = field(default_factory=list)
    next_page_token: str | None = None
    error: str | None = None


@dataclass(frozen=True)
class OsvBatchResult:
    """Validated OSV querybatch response with per-entry isolation."""

    batch_status: str  # ok, http_error, malformed, cardinality_mismatch
    items: list[OsvItemResult] = field(default_factory=list)
    error: str | None = None


@dataclass(frozen=True)
class ScorecardValidationResult:
    """Validated Scorecard observation preserving distinction between missing and zero."""

    status: str  # ok, ok_minimal_no_checks, ok_checks_null, ok_partial_checks, not_found, rate_limited, error, unmapped_repo, malformed
    score: float | None
    checks: list[dict[str, Any]]
    checks_status: str  # ok, empty, missing, null, partial
    malformed_checks_count: int = 0
    error: str | None = None


@dataclass(frozen=True)
class ParsedPurl:
    """Parsed Package URL components (without qualifiers/subpath for identity matching)."""

    type: str
    namespace: str
    name: str
    version: str
    qualifiers: str = ""
    subpath: str = ""


def _version_key_to_purl(vk: dict[str, Any]) -> str | None:
    if not isinstance(vk, dict):
        return None
    system = vk.get("system")
    name = vk.get("name")
    version = vk.get("version")
    if not all(isinstance(x, str) and x for x in (system, name, version)):
        return None
    sys_low = system.lower()
    if sys_low == "pypi":
        norm_name = re.sub(r"[-_.]+", "-", name).lower()
        return f"pkg:pypi/{quote(norm_name, safe='')}@{quote(version, safe='')}"
    if sys_low == "npm":
        return f"pkg:npm/{quote(name, safe='/')}@{quote(version, safe='')}"
    if sys_low == "maven":
        if ":" in name:
            ns, art = name.split(":", 1)
            return f"pkg:maven/{quote(ns, safe='')}/{quote(art, safe='')}@{quote(version, safe='')}"
        return f"pkg:maven/{quote(name, safe='/')}@{quote(version, safe='')}"
    if sys_low in ("go", "golang"):
        return f"pkg:golang/{quote(name.lower(), safe='/')}@{quote(version, safe='')}"
    return f"pkg:{sys_low}/{quote(name, safe='/')}@{quote(version, safe='')}"


def normalize_and_validate_graph(
    data: Any,
    expected_root_purl: str | None = None,
    *,
    upstream_status: str = "ok",
) -> GraphValidationResult:
    """Validate and normalize a deps.dev :dependencies payload without crashing or masking gaps."""
    if upstream_status in ("not_found", "unavailable", "graph_unavailable"):
        return GraphValidationResult(
            status="unavailable",
            root_purl=expected_root_purl,
            nodes=[],
            edges=[],
            errors=[f"Upstream graph status: {upstream_status}"],
        )
    if upstream_status != "ok" or not isinstance(data, dict):
        return GraphValidationResult(
            status="malformed",
            root_purl=expected_root_purl,
            nodes=[],
            edges=[],
            errors=["Graph payload is not a JSON object or HTTP status is not ok"],
        )

    raw_nodes = data.get("nodes")
    if not isinstance(raw_nodes, list) or len(raw_nodes) == 0:
        return GraphValidationResult(
            status="malformed",
            root_purl=expected_root_purl,
            nodes=[],
            edges=[],
            errors=["Dependency response has no nodes"],
        )

    self_indices = [
        i for i, n in enumerate(raw_nodes)
        if isinstance(n, dict) and n.get("relation") == "SELF"
    ]
    if len(self_indices) != 1:
        return GraphValidationResult(
            status="malformed",
            root_purl=expected_root_purl,
            nodes=[],
            edges=[],
            errors=[f"Expected exactly 1 SELF node, found {len(self_indices)}"],
        )

    self_idx = self_indices[0]
    purls: list[str] = []
    for n in raw_nodes:
        if not isinstance(n, dict):
            return GraphValidationResult("malformed", expected_root_purl, [], [], ["Non-object node entry"])
        p = _version_key_to_purl(n.get("versionKey", {}))
        if p is None:
            return GraphValidationResult("malformed", expected_root_purl, [], [], ["Node missing valid versionKey"])
        purls.append(p)

    if len(set(purls)) != len(purls):
        return GraphValidationResult("malformed", expected_root_purl, [], [], ["Duplicate package-version nodes"])

    root_purl = purls[self_idx]
    if expected_root_purl is not None and purl_reconciliation_key(root_purl) != purl_reconciliation_key(expected_root_purl):
        return GraphValidationResult(
            status="malformed",
            root_purl=expected_root_purl,
            nodes=[],
            edges=[],
            errors=[f"SELF node {root_purl} does not match expected root {expected_root_purl}"],
        )

    raw_edges = data.get("edges", [])
    if not isinstance(raw_edges, list):
        return GraphValidationResult("malformed", root_purl, [], [], ["edges is not a list"])

    adjacency: list[list[int]] = [[] for _ in raw_nodes]
    edges: list[dict[str, Any]] = []
    for edge in raw_edges:
        if not isinstance(edge, dict):
            return GraphValidationResult("malformed", root_purl, [], [], ["Non-object edge entry"])
        a, b = edge.get("fromNode"), edge.get("toNode")
        if type(a) is not int or type(b) is not int or a < 0 or b < 0 or a >= len(raw_nodes) or b >= len(raw_nodes):
            return GraphValidationResult("malformed", root_purl, [], [], [f"Invalid edge indices ({a}, {b})"])
        adjacency[a].append(b)
        edges.append({"from": purls[a], "to": purls[b], "requirement": edge.get("requirement", "")})

    depths: dict[int, int] = {self_idx: 0}
    queue = deque([self_idx])
    while queue:
        idx = queue.popleft()
        for child in adjacency[idx]:
            if child not in depths:
                depths[child] = depths[idx] + 1
                queue.append(child)

    errors: list[str] = []
    if data.get("error"):
        errors.append(str(data["error"]))
    for i, node in enumerate(raw_nodes):
        if node.get("errors"):
            errors.append(f"{purls[i]}: {node['errors']}")
    unreachable_count = len(raw_nodes) - len(depths)
    if unreachable_count > 0:
        errors.append(f"{unreachable_count} returned node(s) unreachable from root")

    normalized_nodes = [
        {"purl": purls[i], "key": raw_nodes[i]["versionKey"], "depth": depths.get(i)}
        for i in range(len(raw_nodes))
    ]
    if errors:
        status = "partial"
    elif len(raw_nodes) == 1:
        status = "ok_empty"
    else:
        status = "ok"

    return GraphValidationResult(
        status=status,
        root_purl=root_purl,
        nodes=normalized_nodes,
        edges=edges,
        errors=errors,
        unreachable_count=unreachable_count,
    )


def summarize_threshold_denominators(project_rows: list[dict[str, Any]]) -> dict[str, int]:
    """Produce mutually exclusive denominator accounting across all graph states."""
    eligible = 0
    below_threshold = 0
    partial = 0
    unavailable = 0
    malformed = 0
    zero_dep = 0
    for r in project_rows:
        st = r.get("graph_evidence_status", "unknown")
        if st == "ok_empty":
            zero_dep += 1
        if st in ("unavailable", "graph_unavailable"):
            unavailable += 1
        elif st == "malformed":
            malformed += 1
        elif st in ("partial", "ok_gomod_fallback", "ok_fallback_version"):
            partial += 1
        elif r.get("below_root_threshold", False):
            below_threshold += 1
        elif r.get("eligible_for_threshold", False):
            eligible += 1
    return {
        "total_roots": len(project_rows),
        "eligible_roots": eligible,
        "below_root_threshold": below_threshold,
        "partial_or_fallback_roots": partial,
        "unavailable_graph_roots": unavailable,
        "malformed_graph_roots": malformed,
        "zero_dep_roots": zero_dep,
    }


def evaluate_repo_validated(rec: dict[str, Any]) -> dict[str, Any]:
    """Evaluate a repository record with explicit graph-evidence status rather than collapsing unavailable to NO_DEPS."""
    dd = rec.get("deps_dev", {})
    raw_status = dd.get("status", "unknown")
    nodes = dd.get("nodes", [])
    desc = [n for n in nodes if (n.get("depth") or 0) > 0]
    unreachable = [n for n in nodes if n.get("depth") is None]

    if raw_status in ("graph_unavailable", "not_found", "unavailable"):
        evidence_status = "unavailable"
    elif raw_status in ("malformed", "invalid", "error"):
        evidence_status = "malformed"
    elif raw_status == "ok" and len(desc) == 0 and len(nodes) == 0:
        evidence_status = "malformed"
    elif raw_status == "ok" and len(desc) == 0:
        evidence_status = "ok_empty"
    elif raw_status in ("ok_gomod_fallback", "ok_fallback_version", "partial"):
        evidence_status = raw_status
    elif unreachable:
        evidence_status = "partial"
    else:
        evidence_status = "ok"

    if evidence_status in ("unavailable", "malformed"):
        return {
            "ecosystem": rec["ecosystem"],
            "repo": rec["repo"],
            "deps_status": raw_status,
            "graph_evidence_status": evidence_status,
            "root_scorecard": dd.get("root_scorecard"),
            "descendants": None,
            "scored_count": None,
            "unknown_count": None,
            "unknown_pct": None,
            "low_lt5_count": None,
            "osv_desc_count": None,
            "model_a_binary_flag": None,
            "model_b_worst_link": None,
            "model_c_depth_decayed": None,
            "model_d_lower_bound": None,
            "model_d_upper_bound": None,
            "model_d_confidence": "UNAVAILABLE_GRAPH" if evidence_status == "unavailable" else "MALFORMED_GRAPH",
        }

    if len(desc) == 0:
        return {
            "ecosystem": rec["ecosystem"],
            "repo": rec["repo"],
            "deps_status": raw_status,
            "graph_evidence_status": evidence_status,
            "root_scorecard": dd.get("root_scorecard"),
            "descendants": 0,
            "scored_count": 0,
            "unknown_count": 0,
            "unknown_pct": 0.0,
            "low_lt5_count": 0,
            "osv_desc_count": 0,
            "model_a_binary_flag": False,
            "model_b_worst_link": None,
            "model_c_depth_decayed": None,
            "model_d_lower_bound": None,
            "model_d_upper_bound": None,
            "model_d_confidence": "NO_DEPS",
        }

    scored = [n for n in desc if n.get("scorecard") is not None]
    unknown = [n for n in desc if n.get("scorecard") is None]
    low_lt5 = [n for n in scored if n["scorecard"] < 5.0]
    osv_desc = [n for n in desc if n.get("osv_ids")]

    worst_link = round(min(n["scorecard"] for n in scored), 2) if scored else None
    if scored:
        w_s = [0.5 ** ((n.get("depth") or 1) - 1) for n in scored]
        w_mean = sum(n["scorecard"] * w for n, w in zip(scored, w_s)) / sum(w_s)
        osv_pen = sum(OSV_PENALTY * (0.5 ** ((n.get("depth") or 1) - 1)) for n in osv_desc)
        depth_decayed = round(max(0.0, w_mean - osv_pen), 2)
    else:
        depth_decayed = None

    all_w = [0.5 ** ((n.get("depth") or 1) - 1) for n in desc]
    w_sum = sum(all_w)
    lower = round(sum((n["scorecard"] if n.get("scorecard") is not None else 0.0) * w for n, w in zip(desc, all_w)) / w_sum, 2)
    upper = round(sum((n["scorecard"] if n.get("scorecard") is not None else 10.0) * w for n, w in zip(desc, all_w)) / w_sum, 2)
    unknown_pct = round(100.0 * len(unknown) / len(desc), 2)

    if evidence_status in ("ok_gomod_fallback", "ok_fallback_version", "partial"):
        confidence = "FALLBACK_OR_PARTIAL"
    elif unknown_pct > LOW_CONFIDENCE_UNKNOWN_PCT:
        confidence = "LOW_CONFIDENCE"
    elif unknown_pct > 0:
        confidence = "PARTIAL"
    else:
        confidence = "FULL"

    return {
        "ecosystem": rec["ecosystem"],
        "repo": rec["repo"],
        "deps_status": raw_status,
        "graph_evidence_status": evidence_status,
        "root_scorecard": dd.get("root_scorecard"),
        "descendants": len(desc),
        "scored_count": len(scored),
        "unknown_count": len(unknown),
        "unknown_pct": unknown_pct,
        "low_lt5_count": len(low_lt5),
        "osv_desc_count": len(osv_desc),
        "model_a_binary_flag": (len(low_lt5) > 0) or (len(osv_desc) > 0),
        "model_b_worst_link": worst_link,
        "model_c_depth_decayed": depth_decayed,
        "model_d_lower_bound": lower,
        "model_d_upper_bound": upper,
        "model_d_confidence": confidence,
    }


def parse_osv_batch_response(
    http_status: int | None,
    raw_body: bytes,
    expected_count: int,
) -> OsvBatchResult:
    """Parse OSV /v1/querybatch with per-entry isolation for pagination and item errors."""
    if http_status != 200:
        return OsvBatchResult(batch_status="http_error", error=f"HTTP {http_status}")
    if not raw_body:
        return OsvBatchResult(batch_status="malformed", error="Empty HTTP response body")
    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        return OsvBatchResult(batch_status="malformed", error=f"Invalid JSON: {exc}")

    if not isinstance(payload, dict) or not isinstance(payload.get("results"), list):
        return OsvBatchResult(batch_status="malformed", error="Missing or non-list 'results' field")

    results = payload["results"]
    if len(results) != expected_count:
        return OsvBatchResult(
            batch_status="cardinality_mismatch",
            error=f"Expected {expected_count} results, got {len(results)}",
        )

    isolated: list[OsvItemResult] = []
    for idx, entry in enumerate(results):
        if not isinstance(entry, dict):
            isolated.append(OsvItemResult(index=idx, status="malformed", error="Result item is not an object"))
            continue
        if entry.get("error"):
            isolated.append(OsvItemResult(index=idx, status="error", error=str(entry["error"])))
            continue
        vulns_raw = entry.get("vulns", [])
        if not isinstance(vulns_raw, list) or any(
            not isinstance(v, dict) or not isinstance(v.get("id"), str) or not v["id"]
            for v in vulns_raw
        ):
            isolated.append(OsvItemResult(index=idx, status="malformed", error="Invalid 'vulns' array"))
            continue
        vuln_ids = sorted({v["id"] for v in vulns_raw})
        token = entry.get("next_page_token")
        if token:
            isolated.append(
                OsvItemResult(
                    index=idx,
                    status="paginated",
                    vuln_ids=vuln_ids,
                    next_page_token=str(token),
                )
            )
            continue
        isolated.append(OsvItemResult(index=idx, status="ok", vuln_ids=vuln_ids))

    return OsvBatchResult(batch_status="ok", items=isolated)


def validate_scorecard_payload(
    *,
    http_status: int | None,
    data: Any = None,
    repo_mapped: bool = True,
    expected_repo: str | None = None,
) -> ScorecardValidationResult:
    """Validate Scorecard evidence without ever converting missing/error states to zero."""
    if not repo_mapped:
        return ScorecardValidationResult(status="unmapped_repo", score=None, checks=[], checks_status="missing")
    if http_status == 404:
        return ScorecardValidationResult(status="not_found", score=None, checks=[], checks_status="missing")
    if http_status == 429:
        return ScorecardValidationResult(status="rate_limited", score=None, checks=[], checks_status="missing", error="HTTP 429")
    if http_status is None or http_status >= 500 or http_status != 200:
        return ScorecardValidationResult(status="error", score=None, checks=[], checks_status="missing", error=f"HTTP {http_status}")
    if not isinstance(data, dict):
        return ScorecardValidationResult(status="malformed", score=None, checks=[], checks_status="missing", error="Non-object payload")

    if expected_repo and isinstance(data.get("repo"), dict):
        reported = str(data["repo"].get("name", "")).removeprefix("https://").rstrip("/").removesuffix(".git")
        if reported and reported.lower() != expected_repo.lower():
            return ScorecardValidationResult(
                status="malformed",
                score=None,
                checks=[],
                checks_status="missing",
                error=f"Repository mismatch: {reported} != {expected_repo}",
            )

    raw_score = data.get("score")
    if raw_score is None and "overallScore" in data:
        raw_score = data.get("overallScore")
    if isinstance(raw_score, bool) or not isinstance(raw_score, (int, float)) or not math.isfinite(raw_score) or not 0 <= raw_score <= 10:
        return ScorecardValidationResult(status="malformed", score=None, checks=[], checks_status="missing", error="Invalid numeric score")

    if "checks" not in data:
        return ScorecardValidationResult(status="ok_minimal_no_checks", score=float(raw_score), checks=[], checks_status="missing")

    raw_checks = data.get("checks")
    if raw_checks is None:
        return ScorecardValidationResult(status="ok_checks_null", score=float(raw_score), checks=[], checks_status="null")
    if not isinstance(raw_checks, list):
        return ScorecardValidationResult(status="ok_partial_checks", score=float(raw_score), checks=[], checks_status="partial", malformed_checks_count=1)

    valid_checks: list[dict[str, Any]] = []
    bad_count = 0
    for c in raw_checks:
        if (
            isinstance(c, dict)
            and isinstance(c.get("name"), str)
            and c["name"]
            and type(c.get("score")) is int
            and -1 <= c["score"] <= 10
        ):
            valid_checks.append({"name": c["name"], "score": c["score"]})
        else:
            bad_count += 1

    if bad_count > 0:
        return ScorecardValidationResult(
            status="ok_partial_checks",
            score=float(raw_score),
            checks=valid_checks,
            checks_status="partial",
            malformed_checks_count=bad_count,
        )
    return ScorecardValidationResult(
        status="ok",
        score=float(raw_score),
        checks=valid_checks,
        checks_status="empty" if len(valid_checks) == 0 else "ok",
    )


def parse_purl(purl_str: str) -> ParsedPurl | None:
    """Parse a Package URL string into structured components."""
    if not isinstance(purl_str, str) or not purl_str.startswith("pkg:"):
        return None
    body = purl_str[4:]
    subpath = ""
    if "#" in body:
        body, subpath = body.split("#", 1)
    qualifiers = ""
    if "?" in body:
        body, qualifiers = body.split("?", 1)
    if "/" not in body:
        return None
    pkg_type, rest = body.split("/", 1)
    pkg_type = pkg_type.lower()
    if not pkg_type or not rest:
        return None
    if "@" in rest:
        path_part, version = rest.rsplit("@", 1)
    else:
        path_part, version = rest, ""
    if "/" in path_part:
        namespace, name = path_part.rsplit("/", 1)
    else:
        namespace, name = "", path_part
    return ParsedPurl(
        type=pkg_type,
        namespace=unquote(namespace),
        name=unquote(name),
        version=unquote(version),
        qualifiers=qualifiers,
        subpath=subpath,
    )


def canonicalize_purl(purl_str: str, *, mode: str = "spec") -> str:
    """Canonicalize PURL according to ecosystem rules without destroying case-sensitive Maven/npm names in spec mode."""
    parsed = parse_purl(purl_str)
    if parsed is None:
        return purl_str
    t = parsed.type
    ns = parsed.namespace
    nm = parsed.name
    ver = parsed.version

    if t == "pypi":
        ns = ""
        nm = re.sub(r"[-_.]+", "-", nm).lower()
    elif t in ("golang", "go"):
        t = "golang"
        ns = ns.lower()
        nm = nm.lower()
    elif t == "github":
        ns = ns.lower()
        nm = nm.lower()
    elif t == "npm":
        # Per purl-spec, npm namespace/name can be case-sensitive for legacy packages (e.g. JSONStream).
        # 'reconcile' mode lowers for joining against case-collapsed registry/GUAC records.
        if mode == "reconcile":
            ns = ns.lower()
            nm = nm.lower()
    elif t == "maven":
        # Per purl-spec, Maven groupId (namespace) and artifactId (name) are case-sensitive.
        if mode == "reconcile":
            ns = ns.lower()
            nm = nm.lower()

    path = f"{quote(ns, safe='/')}/{quote(nm, safe='')}" if ns else quote(nm, safe="")
    ver_part = f"@{quote(ver, safe='')}" if ver else ""
    return f"pkg:{t}/{path}{ver_part}"


def purl_reconciliation_key(purl_str: str) -> tuple[str, str, str, str] | str:
    """Normalized lookup key for cross-tool joining while preserving original spec-compliant PURL separately."""
    parsed = parse_purl(purl_str)
    if parsed is None:
        return purl_str
    t = "golang" if parsed.type == "go" else parsed.type
    nm = re.sub(r"[-_.]+", "-", parsed.name).lower() if t == "pypi" else parsed.name.lower()
    ns = "" if t == "pypi" else parsed.namespace.lower()
    return (t, ns, nm, parsed.version)


def stratify_syft_components(sbom: dict[str, Any]) -> dict[str, Any]:
    """Stratify Syft CycloneDX components by explicit component type (library+application vs file vs ML model)."""
    comps = sbom.get("components", [])
    by_type = Counter(c.get("type", "unknown") for c in comps)
    missing_by_type = Counter(c.get("type", "unknown") for c in comps if not c.get("purl"))
    package_types = ("library", "application")
    package_comps = [c for c in comps if c.get("type") in package_types]
    pkg_with_purl = sum(1 for c in package_comps if c.get("purl"))
    pkg_missing_purl = len(package_comps) - pkg_with_purl
    return {
        "total_components": len(comps),
        "by_component_type": dict(by_type),
        "missing_purl_total": sum(missing_by_type.values()),
        "missing_purl_by_type": dict(missing_by_type),
        "package_components": len(package_comps),
        "package_with_purl": pkg_with_purl,
        "package_missing_purl": pkg_missing_purl,
        "package_missing_purl_pct": round(100.0 * pkg_missing_purl / max(len(package_comps), 1), 2),
    }


def stratify_mixed_case_purls(
    sboms: list[tuple[str, dict[str, Any]]],
    guac_packages: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Break down mixed-case PURLs by ecosystem and compare against GUAC v1.1.0 normalized fields."""
    guac_lookup: dict[tuple[str, str, str], tuple[str, str, str]] = {}
    for pkg in guac_packages or []:
        t = pkg["type"]
        for ns in pkg.get("namespaces", []):
            for nm in ns.get("names", []):
                guac_lookup[(t, ns["namespace"].lower(), nm["name"].lower())] = (
                    t,
                    ns["namespace"],
                    nm["name"],
                )

    spec_case_sensitive_types = {"maven", "npm"}
    by_type = Counter()
    ns_name_mixed_by_type = Counter()
    version_only_mixed_by_type = Counter()
    unique_by_type: dict[str, set[str]] = {}
    examples: list[dict[str, Any]] = []
    seen_examples: set[str] = set()

    for sbom_name, sbom in sboms:
        for comp in sbom.get("components", []):
            raw_purl = comp.get("purl")
            if not isinstance(raw_purl, str) or not raw_purl:
                continue
            base = raw_purl.split("#", 1)[0].split("?", 1)[0]
            if base == base.lower():
                continue
            parsed = parse_purl(raw_purl)
            if parsed is None:
                continue
            t = "golang" if parsed.type == "go" else parsed.type
            by_type[t] += 1
            unique_by_type.setdefault(t, set()).add(base)
            has_ns_or_name_upper = (
                parsed.namespace != parsed.namespace.lower()
                or parsed.name != parsed.name.lower()
            )
            if has_ns_or_name_upper:
                ns_name_mixed_by_type[t] += 1
            else:
                version_only_mixed_by_type[t] += 1

            g_match = guac_lookup.get((t, parsed.namespace.lower(), parsed.name.lower()))
            guac_norm_purl = None
            if g_match is not None:
                gt, gns, gnm = g_match
                path = f"{gns}/{gnm}" if gns else gnm
                guac_norm_purl = f"pkg:{gt}/{path}@{parsed.version}"

            if not has_ns_or_name_upper:
                classification = "version_only_mixed_case"
            elif t in spec_case_sensitive_types:
                classification = "case_sensitive_identity_risk"
            else:
                classification = "spec_normalized_lowercase"

            if base not in seen_examples and (
                t in ("maven", "npm", "github", "golang", "pypi")
            ):
                if len(examples) < 25 or t in ("maven", "npm"):
                    seen_examples.add(base)
                    examples.append({
                        "sbom": sbom_name,
                        "ecosystem": t,
                        "original_purl": base,
                        "guac_normalized_purl": guac_norm_purl,
                        "guac_namespace": g_match[1] if g_match else None,
                        "guac_name": g_match[2] if g_match else None,
                        "ns_or_name_mixed_case": has_ns_or_name_upper,
                        "classification": classification,
                    })

    return {
        "total_mixed_case_occurrences": sum(by_type.values()),
        "by_ecosystem_occurrences": dict(by_type),
        "by_ecosystem_unique": {k: len(v) for k, v in unique_by_type.items()},
        "ns_or_name_mixed_by_ecosystem": dict(ns_name_mixed_by_type),
        "version_only_mixed_by_ecosystem": dict(version_only_mixed_by_type),
        "examples": examples,
    }


def reconcile_joined_sbom(
    dataset_packages: dict[str, dict[str, Any]],
    syft_sbom: dict[str, Any],
    edges: list[dict[str, Any]],
) -> dict[str, Any]:
    """Reconcile registry packages with Syft components without dropping mixed-case hashes or dependency types."""
    syft_by_key: dict[Any, dict[str, Any]] = {}
    for comp in syft_sbom.get("components", []):
        raw_purl = comp.get("purl")
        if isinstance(raw_purl, str) and raw_purl:
            syft_by_key.setdefault(purl_reconciliation_key(raw_purl), comp)

    reconciled_components = []
    hashes_preserved = 0
    syft_matched = 0
    for identifier, pkg in sorted(dataset_packages.items()):
        registry_id = pkg.get("artifact", {}).get("registry_purl", identifier)
        matched = syft_by_key.get(purl_reconciliation_key(registry_id)) or syft_by_key.get(purl_reconciliation_key(identifier))
        spec_purl = canonicalize_purl(matched["purl"], mode="spec") if matched and matched.get("purl") else canonicalize_purl(identifier, mode="spec")
        props = [{"name": "bear:dependency-evidence", "value": "deps.dev resolved dependency graph"}]
        if pkg.get("syft_observed") is not None:
            props.append({"name": "bear:syft-observed", "value": str(pkg["syft_observed"]).lower()})
        comp_out: dict[str, Any] = {
            "type": "library",
            "name": pkg["key"]["name"],
            "version": pkg["key"]["version"],
            "purl": spec_purl,
            "bom-ref": identifier,
            "properties": props,
        }
        if matched:
            syft_matched += 1
            if "hashes" in matched:
                comp_out["hashes"] = copy.deepcopy(matched["hashes"])
                hashes_preserved += 1
            props.append({"name": "bear:syft-purl", "value": matched["purl"].split("?", 1)[0]})
        reconciled_components.append(comp_out)

    edge_map: dict[str, list[dict[str, str]]] = {}
    for e in edges:
        edge_map.setdefault(e["from"], []).append(
            {"to": e["to"], "dependencyType": e.get("dependencyType", "DIRECT" if e.get("depth") == 1 else "INDIRECT")}
        )
    dep_entries = [
        {
            "ref": src,
            "dependsOn": sorted({item["to"] for item in items}),
            "bear:edgeTypes": sorted(items, key=lambda x: x["to"]),
        }
        for src, items in sorted(edge_map.items())
    ]
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": reconciled_components,
        "dependencies": dep_entries,
        "summary": {
            "total_packages": len(reconciled_components),
            "syft_matched": syft_matched,
            "hashes_preserved": hashes_preserved,
        },
    }
