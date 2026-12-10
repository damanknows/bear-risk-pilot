import json
import re
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import quote
import requests

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"
CACHE_PATH = DATA_DIR / "api_cache.json"

OSV_ECOSYSTEM = {"go": "Go", "pypi": "PyPI", "npm": "npm", "maven": "Maven"}
session = requests.Session()
cache = json.loads(CACHE_PATH.read_text()) if CACHE_PATH.exists() else {}


def save_cache():
    CACHE_PATH.write_text(json.dumps(cache, indent=2))


def cached_get(url: str, force: bool = False):
    if not force and url in cache:
        return cache[url]
    r = session.get(url, timeout=20)
    if r.status_code == 200:
        cache[url] = r.json()
        return cache[url]
    if r.status_code == 404:
        cache[url] = None
        return None
    return None


def osv_batch(queries: list[dict]) -> list[list[str]]:
    out = []
    for i in range(0, len(queries), 400):
        r = session.post(
            "https://api.osv.dev/v1/querybatch",
            json={"queries": queries[i : i + 400]},
            timeout=30,
        )
        r.raise_for_status()
        out.extend([[v["id"] for v in res.get("vulns", [])] for res in r.json().get("results", [])])
    return out


def resolve_repo_and_sc(system: str, name: str, version: str):
    v_url = f"https://api.deps.dev/v3/systems/{system}/packages/{quote(name, safe='')}/versions/{quote(version, safe='')}"
    v_data = cached_get(v_url) or {}
    repos = [
        rp["projectKey"]["id"]
        for rp in v_data.get("relatedProjects", [])
        if rp.get("relationType") == "SOURCE_REPO" and rp.get("projectKey", {}).get("id")
    ]
    if len(set(repos)) != 1:
        return {"repo": None, "repo_status": "ambiguous" if len(set(repos)) > 1 else "unknown", "scorecard": None}
    proj = repos[0]
    p_data = cached_get(f"https://api.deps.dev/v3/projects/{quote(proj, safe='')}") or {}
    return {"repo": proj, "repo_status": "ok", "scorecard": (p_data.get("scorecard") or {}).get("overallScore")}


def try_depsdev_fallback(ecosystem: str, pkg: str):
    """Try the last 8 stable versions if isDefault has no graph yet."""
    pkg_meta = cached_get(f"https://api.deps.dev/v3/systems/{ecosystem}/packages/{quote(pkg, safe='')}")
    if not pkg_meta or not pkg_meta.get("versions"):
        return None

    versions = [
        v["versionKey"]["version"]
        for v in pkg_meta["versions"]
        if not any(tag in v["versionKey"]["version"].lower() for tag in ("alpha", "beta", "rc", "dev", "snapshot", "m1", "m2"))
    ]
    for ver in reversed(versions[-10:]):
        dep_url = f"https://api.deps.dev/v3/systems/{ecosystem}/packages/{quote(pkg, safe='')}/versions/{quote(ver, safe='')}:dependencies"
        graph = cached_get(dep_url)
        if graph and graph.get("nodes"):
            nodes = graph["nodes"]
            adj = {i: [] for i in range(len(nodes))}
            for e in graph.get("edges", []):
                adj[e["fromNode"]].append(e["toNode"])
            depths = {0: 0}
            q = deque([0])
            while q:
                cur = q.popleft()
                for nxt in adj[cur]:
                    if nxt not in depths:
                        depths[nxt] = depths[cur] + 1
                        q.append(nxt)
            osv_res = osv_batch([
                {"package": {"name": n["versionKey"]["name"], "ecosystem": OSV_ECOSYSTEM[n["versionKey"]["system"].lower()]}, "version": n["versionKey"]["version"]}
                for n in nodes
            ])
            def enrich(pair):
                idx, n = pair
                vk = n["versionKey"]
                meta = resolve_repo_and_sc(vk["system"].lower(), vk["name"], vk["version"])
                return {"system": vk["system"].lower(), "name": vk["name"], "version": vk["version"], "depth": depths.get(idx), "osv_ids": osv_res[idx], **meta}
            with ThreadPoolExecutor(max_workers=6) as pool:
                enriched = list(pool.map(enrich, enumerate(nodes)))
            return summarize_graph("ok_fallback_version", ver, enriched)
    return None


def parse_gomod_fallback(repo: str, pkg: str):
    """Fallback for Go repos when deps.dev :dependencies is unavailable: parse go.mod."""
    slug = repo.replace("/", "__")
    gomod = DATA_DIR / "repos" / slug / "go.mod"
    if not gomod.exists():
        return None

    text = gomod.read_text()
    root_sc = (cached_get(f"https://api.deps.dev/v3/projects/{quote('github.com/' + repo, safe='')}") or {}).get("scorecard", {}).get("overallScore")

    # Match require lines inside require (...) or single-line require
    req_re = re.compile(r"^\s*(?:require\s+)?([a-zA-Z0-9.\-_/]+)\s+(v[^\s]+)(\s+//\s*indirect)?")
    deps = []
    in_block = False
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("require ("):
            in_block = True
            continue
        if in_block and s == ")":
            in_block = False
            continue
        if in_block or s.startswith("require "):
            m = req_re.match(line)
            if m:
                mod, ver, indirect = m.group(1), m.group(2), bool(m.group(3))
                if mod != "go" and "." in mod:
                    deps.append((mod, ver, 2 if indirect else 1))

    # Deduplicate
    seen = {}
    for mod, ver, depth in deps:
        seen[(mod, ver)] = min(seen.get((mod, ver), depth), depth)
    items = [(m, v, d) for (m, v), d in seen.items()]

    osv_res = osv_batch([{"package": {"name": m, "ecosystem": "Go"}, "version": v} for m, v, _ in items]) if items else []

    def enrich(pair):
        idx, (m, v, d) = pair
        meta = resolve_repo_and_sc("go", m, v)
        return {"system": "go", "name": m, "version": v, "depth": d, "osv_ids": osv_res[idx], **meta}

    with ThreadPoolExecutor(max_workers=6) as pool:
        descendants = list(pool.map(enrich, enumerate(items)))

    root_node = {"system": "go", "name": pkg, "version": "HEAD", "depth": 0, "osv_ids": [], "repo": f"github.com/{repo}", "repo_status": "ok", "scorecard": root_sc}
    return summarize_graph("ok_gomod_fallback", "go.mod", [root_node] + descendants)


def summarize_graph(status: str, version: str, nodes: list[dict]):
    desc = [n for n in nodes if (n["depth"] or 0) > 0]
    scored = [n for n in desc if n["scorecard"] is not None]
    unk = len(desc) - len(scored)
    return {
        "status": status,
        "version": version,
        "root_scorecard": nodes[0]["scorecard"],
        "descendant_count": len(desc),
        "scored_descendants": len(scored),
        "unknown_scorecard_count": unk,
        "unknown_scorecard_pct": round(100 * unk / max(len(desc), 1), 2),
        "low_score_lt5_count": sum(1 for n in scored if n["scorecard"] < 5.0),
        "osv_matched_descendants": sum(1 for n in desc if n["osv_ids"]),
        "nodes": nodes,
    }


def main():
    summary = json.loads((DATA_DIR / "summary.json").read_text())
    for row in summary:
        if row["deps_status"] == "ok":
            continue
        slug = row["repo"].replace("/", "__")
        raw_path = DATA_DIR / "raw" / f"{slug}.json"
        rec = json.loads(raw_path.read_text())
        print(f"==> Recovering [{row['ecosystem']}] {row['repo']}...")

        recovered = try_depsdev_fallback(row["ecosystem"], rec["package"])
        if not recovered and row["ecosystem"] == "go":
            recovered = parse_gomod_fallback(row["repo"], rec["package"])

        if recovered:
            rec["deps_dev"] = recovered
            raw_path.write_text(json.dumps(rec, indent=2))
            row["deps_status"] = recovered["status"]
            row["root_scorecard"] = recovered["root_scorecard"]
            row["deps_descendants"] = recovered["descendant_count"]
            row["deps_unknown_sc_pct"] = recovered["unknown_scorecard_pct"]
            row["deps_low_sc_lt5"] = recovered["low_score_lt5_count"]
            row["deps_osv_pkgs"] = recovered["osv_matched_descendants"]
            print(f"    -> {recovered['status']} ({recovered['version']}): {recovered['descendant_count']} descendants, root SC={recovered['root_scorecard']}")
        else:
            print("    -> still unavailable")
        save_cache()

    (DATA_DIR / "summary.json").write_text(json.dumps(summary, indent=2))
    print("\nUpdated data/summary.json and data/raw/*.json.")


if __name__ == "__main__":
    main()
