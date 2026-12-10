import json
import shutil
import subprocess
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import quote
import requests

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"
CACHE_PATH = DATA_DIR / "api_cache.json"

OSV_ECOSYSTEM = {"go": "Go", "pypi": "PyPI", "npm": "npm", "maven": "Maven"}
TOOLCHAIN_PREFIXES = ("pkg:golang/stdlib", "pkg:golang/toolchain")

_thread_local = threading.local()
_cache_lock = threading.Lock()
cache = json.loads(CACHE_PATH.read_text()) if CACHE_PATH.exists() else {}


def get_session() -> requests.Session:
    if not hasattr(_thread_local, "session"):
        _thread_local.session = requests.Session()
    return _thread_local.session


def save_cache():
    with _cache_lock:
        CACHE_PATH.write_text(json.dumps(cache, indent=2))


def cached_get(url: str):
    with _cache_lock:
        if url in cache:
            return cache[url]
    for attempt in range(4):
        try:
            r = get_session().get(url, timeout=20)
            if r.status_code == 200:
                data = r.json()
                with _cache_lock:
                    cache[url] = data
                return data
            if r.status_code == 404:
                with _cache_lock:
                    cache[url] = None
                return None
        except requests.exceptions.RequestException:
            pass
        time.sleep(1.5 * (attempt + 1))
    return None


def is_toolchain(purl: str, name: str = "") -> bool:
    p = (purl or "").lower()
    return p.startswith(TOOLCHAIN_PREFIXES) or name.lower() in {"stdlib", "go"}


def osv_batch_query(queries: list[dict]) -> list[list[str]]:
    out = []
    for i in range(0, len(queries), 400):
        chunk = queries[i : i + 400]
        for attempt in range(4):
            try:
                r = get_session().post(
                    "https://api.osv.dev/v1/querybatch",
                    json={"queries": chunk},
                    timeout=30,
                )
                r.raise_for_status()
                for res in r.json().get("results", []):
                    out.append([v["id"] for v in res.get("vulns", [])])
                break
            except requests.exceptions.RequestException:
                if attempt == 3:
                    raise
                time.sleep(1.5 * (attempt + 1))
    return out


def run_syft_scan(repo: str) -> dict:
    slug = repo.replace("/", "__")
    clone_dir = DATA_DIR / "repos" / slug
    sbom_path = DATA_DIR / "sboms" / f"{slug}.cdx.json"

    if not clone_dir.exists():
        for attempt in range(3):
            try:
                subprocess.run(
                    ["git", "clone", "--depth=1", f"https://github.com/{repo}.git", str(clone_dir)],
                    check=True,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                break
            except subprocess.CalledProcessError:
                shutil.rmtree(clone_dir, ignore_errors=True)
                if attempt == 2:
                    raise
                time.sleep(2 * (attempt + 1))
    if not sbom_path.exists():
        subprocess.run(
            ["syft", "scan", f"dir:{clone_dir}", "-o", f"cyclonedx-json={sbom_path}"],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    doc = json.loads(sbom_path.read_text())
    comps = doc.get("components", [])
    with_purl = [c for c in comps if c.get("purl")]
    missing_purl = len(comps) - len(with_purl)

    # Deduplicate PURLs for OSV batching
    unique_purls = sorted({c["purl"] for c in with_purl})
    osv_hits = osv_batch_query([{"package": {"purl": p}} for p in unique_purls]) if unique_purls else []

    raw_vulns = 0
    toolchain_vulns = 0
    third_party_vuln_pkgs = 0
    toolchain_vuln_pkgs = 0

    for purl, vids in zip(unique_purls, osv_hits):
        if not vids:
            continue
        raw_vulns += len(vids)
        if is_toolchain(purl):
            toolchain_vulns += len(vids)
            toolchain_vuln_pkgs += 1
        else:
            third_party_vuln_pkgs += 1

    return {
        "sbom_path": str(sbom_path.relative_to(ROOT)),
        "total_components": len(comps),
        "unique_purls": len(unique_purls),
        "missing_purl_count": missing_purl,
        "missing_purl_pct": round(100 * missing_purl / max(len(comps), 1), 2),
        "osv_raw_hits": raw_vulns,
        "osv_toolchain_hits": toolchain_vulns,
        "osv_toolchain_pkgs": toolchain_vuln_pkgs,
        "osv_third_party_pkgs": third_party_vuln_pkgs,
        "binary_flag_raw": (toolchain_vuln_pkgs + third_party_vuln_pkgs) > 0,
        "binary_flag_third_party_only": third_party_vuln_pkgs > 0,
    }


def resolve_repo_and_scorecard(system: str, name: str, version: str):
    v_url = (
        f"https://api.deps.dev/v3/systems/{system}/packages/"
        f"{quote(name, safe='')}/versions/{quote(version, safe='')}"
    )
    v_data = cached_get(v_url) or {}
    source_repos = [
        rp["projectKey"]["id"]
        for rp in v_data.get("relatedProjects", [])
        if rp.get("relationType") == "SOURCE_REPO" and rp.get("projectKey", {}).get("id")
    ]
    if len(set(source_repos)) != 1:
        status = "ambiguous" if len(set(source_repos)) > 1 else "unknown"
        return {"repo": None, "repo_status": status, "scorecard": None}

    proj_id = source_repos[0]
    p_url = f"https://api.deps.dev/v3/projects/{quote(proj_id, safe='')}"
    p_data = cached_get(p_url) or {}
    sc = (p_data.get("scorecard") or {}).get("overallScore")
    return {"repo": proj_id, "repo_status": "ok", "scorecard": sc}


def run_depsdev_graph(ecosystem: str, pkg: str) -> dict:
    pkg_url = f"https://api.deps.dev/v3/systems/{ecosystem}/packages/{quote(pkg, safe='')}"
    pkg_meta = cached_get(pkg_url)
    if not pkg_meta or not pkg_meta.get("versions"):
        return {"status": "not_found", "nodes": []}

    default_v = next(
        (v["versionKey"]["version"] for v in pkg_meta["versions"] if v.get("isDefault")),
        pkg_meta["versions"][-1]["versionKey"]["version"],
    )
    dep_url = (
        f"https://api.deps.dev/v3/systems/{ecosystem}/packages/"
        f"{quote(pkg, safe='')}/versions/{quote(default_v, safe='')}:dependencies"
    )
    graph = cached_get(dep_url)
    if not graph or not graph.get("nodes"):
        return {"status": "graph_unavailable", "version": default_v, "nodes": []}

    nodes = graph["nodes"]
    adj = {i: [] for i in range(len(nodes))}
    for e in graph.get("edges", []):
        adj[e["fromNode"]].append(e["toNode"])

    # Shortest-path BFS depths matching PR #30 normalize_graph
    depths = {0: 0}
    q = deque([0])
    while q:
        cur = q.popleft()
        for nxt in adj[cur]:
            if nxt not in depths:
                depths[nxt] = depths[cur] + 1
                q.append(nxt)

    # Batch OSV for all graph nodes
    osv_queries = [
        {
            "package": {
                "name": n["versionKey"]["name"],
                "ecosystem": OSV_ECOSYSTEM.get(n["versionKey"]["system"].lower(), ecosystem),
            },
            "version": n["versionKey"]["version"],
        }
        for n in nodes
    ]
    osv_results = osv_batch_query(osv_queries)

    # Resolve repos + Scorecards concurrently (politeness cap: 6 workers)
    def enrich(idx_node):
        idx, n = idx_node
        vk = n["versionKey"]
        meta = resolve_repo_and_scorecard(vk["system"].lower(), vk["name"], vk["version"])
        return {
            "system": vk["system"].lower(),
            "name": vk["name"],
            "version": vk["version"],
            "relation": n.get("relation"),
            "depth": depths.get(idx),
            "osv_ids": osv_results[idx],
            **meta,
        }

    with ThreadPoolExecutor(max_workers=6) as pool:
        enriched = list(pool.map(enrich, enumerate(nodes)))

    descendants = [n for n in enriched if (n["depth"] or 0) > 0]
    scored = [n for n in descendants if n["scorecard"] is not None]
    unknown_sc = len(descendants) - len(scored)
    low_sc = sum(1 for n in scored if n["scorecard"] < 5.0)
    osv_matched = sum(1 for n in descendants if n["osv_ids"])

    return {
        "status": "ok",
        "version": default_v,
        "root_scorecard": enriched[0]["scorecard"],
        "descendant_count": len(descendants),
        "scored_descendants": len(scored),
        "unknown_scorecard_count": unknown_sc,
        "unknown_scorecard_pct": round(100 * unknown_sc / max(len(descendants), 1), 2),
        "low_score_lt5_count": low_sc,
        "osv_matched_descendants": osv_matched,
        "nodes": enriched,
    }


def main():
    targets = json.loads((ROOT / "repos.json").read_text())
    summary = []

    for item in targets:
        print(f"==> [{item['ecosystem']}] {item['repo']} ({item['package']})")
        syft_res = run_syft_scan(item["repo"])
        deps_res = run_depsdev_graph(item["ecosystem"], item["package"])
        save_cache()

        slug = item["repo"].replace("/", "__")
        full_record = {**item, "syft": syft_res, "deps_dev": deps_res}
        (DATA_DIR / "raw" / f"{slug}.json").write_text(json.dumps(full_record, indent=2))

        summary.append({
            "ecosystem": item["ecosystem"],
            "repo": item["repo"],
            "syft_total": syft_res["total_components"],
            "syft_missing_purl": syft_res["missing_purl_count"],
            "syft_missing_purl_pct": syft_res["missing_purl_pct"],
            "syft_toolchain_osv": syft_res["osv_toolchain_hits"],
            "syft_third_party_osv_pkgs": syft_res["osv_third_party_pkgs"],
            "syft_flag_flipped_by_toolchain": (
                syft_res["binary_flag_raw"] and not syft_res["binary_flag_third_party_only"]
            ),
            "deps_status": deps_res["status"],
            "root_scorecard": deps_res.get("root_scorecard"),
            "deps_descendants": deps_res.get("descendant_count", 0),
            "deps_unknown_sc_pct": deps_res.get("unknown_scorecard_pct"),
            "deps_low_sc_lt5": deps_res.get("low_score_lt5_count"),
            "deps_osv_pkgs": deps_res.get("osv_matched_descendants"),
        })

    (DATA_DIR / "summary.json").write_text(json.dumps(summary, indent=2))
    print("\nSaved data/summary.json and 16 raw repo files in data/raw/.")


if __name__ == "__main__":
    main()
