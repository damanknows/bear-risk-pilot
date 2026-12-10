import json
from pathlib import Path
import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"
RAW_DIR = DATA_DIR / "raw"
CHART_DIR = ROOT / "charts"
CHART_DIR.mkdir(exist_ok=True)

OSV_PENALTY = 1.5
LOW_CONFIDENCE_UNKNOWN_PCT = 20.0


def evaluate_repo(rec: dict) -> dict:
    dd = rec["deps_dev"]
    syft = rec["syft"]
    nodes = dd.get("nodes", [])
    desc = [n for n in nodes if (n.get("depth") or 0) > 0]

    total_desc = len(desc)
    scored = [n for n in desc if n.get("scorecard") is not None]
    unknown = [n for n in desc if n.get("scorecard") is None]
    low_lt5 = [n for n in scored if n["scorecard"] < 5.0]
    osv_desc = [n for n in desc if n.get("osv_ids")]

    # Model A: PR #40 binary trigger
    binary_flag = (len(low_lt5) > 0) or (len(osv_desc) > 0)

    if total_desc == 0:
        return {
            "ecosystem": rec["ecosystem"],
            "repo": rec["repo"],
            "deps_status": dd.get("status"),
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
            "model_d_band_width": 0.0,
            "model_d_confidence": "NO_DEPS",
            "syft_total": syft["total_components"],
            "syft_missing_purl_pct": syft["missing_purl_pct"],
            "syft_toolchain_osv": syft["osv_toolchain_hits"],
            "syft_third_party_osv_pkgs": syft["osv_third_party_pkgs"],
        }

    # Model B: Worst-link minimum across scored descendants
    worst_link = min(n["scorecard"] for n in scored) if scored else None

    # Model C: Depth-decayed weighted score (scored only) with OSV penalty
    if scored:
        weights_s = [0.5 ** ((n["depth"] or 1) - 1) for n in scored]
        w_mean = sum(n["scorecard"] * w for n, w in zip(scored, weights_s)) / sum(weights_s)
        osv_w_pen = sum(OSV_PENALTY * (0.5 ** ((n["depth"] or 1) - 1)) for n in osv_desc)
        depth_decayed = round(max(0.0, w_mean - osv_w_pen), 2)
    else:
        depth_decayed = None

    # Model D: Coverage-gated [Lower, Upper] interval bounds across ALL descendants
    all_weights = [0.5 ** ((n["depth"] or 1) - 1) for n in desc]
    w_sum = sum(all_weights)
    lower_num = sum((n["scorecard"] if n["scorecard"] is not None else 0.0) * w for n, w in zip(desc, all_weights))
    upper_num = sum((n["scorecard"] if n["scorecard"] is not None else 10.0) * w for n, w in zip(desc, all_weights))
    lower_bound = round(lower_num / w_sum, 2)
    upper_bound = round(upper_num / w_sum, 2)
    unknown_pct = round(100.0 * len(unknown) / total_desc, 2)

    if unknown_pct > LOW_CONFIDENCE_UNKNOWN_PCT:
        confidence = "LOW_CONFIDENCE"
    elif unknown_pct > 0:
        confidence = "PARTIAL"
    else:
        confidence = "FULL"

    return {
        "ecosystem": rec["ecosystem"],
        "repo": rec["repo"],
        "deps_status": dd.get("status"),
        "root_scorecard": dd.get("root_scorecard"),
        "descendants": total_desc,
        "scored_count": len(scored),
        "unknown_count": len(unknown),
        "unknown_pct": unknown_pct,
        "low_lt5_count": len(low_lt5),
        "osv_desc_count": len(osv_desc),
        "model_a_binary_flag": binary_flag,
        "model_b_worst_link": round(worst_link, 2) if worst_link is not None else None,
        "model_c_depth_decayed": depth_decayed,
        "model_d_lower_bound": lower_bound,
        "model_d_upper_bound": upper_bound,
        "model_d_band_width": round(upper_bound - lower_bound, 2),
        "model_d_confidence": confidence,
        "syft_total": syft["total_components"],
        "syft_missing_purl_pct": syft["missing_purl_pct"],
        "syft_toolchain_osv": syft["osv_toolchain_hits"],
        "syft_third_party_osv_pkgs": syft["osv_third_party_pkgs"],
    }


def make_charts(rows: list[dict]):
    plt.rcParams.update({"font.size": 10, "axes.edgecolor": "#cccccc", "axes.linewidth": 0.8})

    # Chart 1: Root Scorecard vs Model B (Worst-Link), Model C (Depth-Decayed), Model D [L, U]
    with_deps = [r for r in rows if r["descendants"] > 0]
    labels = [f"{r['repo'].split('/')[1]} ({r['ecosystem']})" for r in with_deps]
    y = np.arange(len(with_deps))

    fig, ax = plt.subplots(figsize=(10.5, 6.8))
    for i, r in enumerate(with_deps):
        # Coverage uncertainty interval [L, U]
        ax.hlines(i, r["model_d_lower_bound"], r["model_d_upper_bound"], color="#93c5fd", linewidth=6, alpha=0.85, label="Model D: Coverage Bounds [L, U]" if i == 0 else "")
        if r["root_scorecard"] is not None:
            ax.scatter(r["root_scorecard"], i, color="#1d4ed8", s=70, zorder=4, label="Root Scorecard" if i == 0 else "")
        if r["model_c_depth_decayed"] is not None:
            ax.scatter(r["model_c_depth_decayed"], i, color="#059669", marker="D", s=55, zorder=5, label="Model C: Depth-Decayed" if i == 0 else "")
        if r["model_b_worst_link"] is not None:
            ax.scatter(r["model_b_worst_link"], i, color="#dc2626", marker="x", s=65, linewidths=2, zorder=6, label="Model B: Worst-Link Min" if i == 0 else "")

    ax.axvline(5.0, color="#6b7280", linestyle="--", linewidth=1, label="Low-Score Cutoff (5.0)")
    ax.set_yticks(y)
    ax.set_yticklabels(labels)
    ax.invert_yaxis()
    ax.set_xlim(-0.3, 10.3)
    ax.set_xlabel("OpenSSF Scorecard Scale (0–10)")
    ax.set_title("Inherited-Risk Ablation: Root Score vs. Worst-Link, Depth-Decayed & Coverage Bounds", fontweight="bold", pad=12)
    ax.grid(axis="x", linestyle=":", alpha=0.5)
    ax.legend(loc="lower left", frameon=True, fontsize=8.8)
    fig.tight_layout()
    fig.savefig(CHART_DIR / "01_ablation_models.png", dpi=180)
    plt.close(fig)

    # Chart 2: Descendant Composition (Scored >=5 vs Low <5 vs Unknown) as % of descendants
    fig, ax = plt.subplots(figsize=(10.5, 6.5))
    safe_pct = [100 * (r["scored_count"] - r["low_lt5_count"]) / r["descendants"] for r in with_deps]
    low_pct = [100 * r["low_lt5_count"] / r["descendants"] for r in with_deps]
    unk_pct = [r["unknown_pct"] for r in with_deps]

    ax.barh(y, safe_pct, color="#10b981", label="Scored >= 5.0")
    ax.barh(y, low_pct, left=safe_pct, color="#ef4444", label="Low-Scoring (< 5.0)")
    ax.barh(y, unk_pct, left=np.array(safe_pct) + np.array(low_pct), color="#9ca3af", label="Unknown Scorecard")

    for i, r in enumerate(with_deps):
        ax.text(101.5, i, f"n={r['descendants']}", va="center", fontsize=8.5, color="#374151")

    ax.set_yticks(y)
    ax.set_yticklabels(labels)
    ax.invert_yaxis()
    ax.set_xlim(0, 114)
    ax.set_xlabel("Share of Transitive Descendants (%)")
    ax.set_title("Transitive Dependency Posture & Missing-Scorecard Blind Spots Across 4 Ecosystems", fontweight="bold", pad=30)
    ax.legend(loc="lower center", bbox_to_anchor=(0.5, 1.01), ncol=3, frameon=False)
    fig.tight_layout()
    fig.savefig(CHART_DIR / "02_descendant_posture.png", dpi=180)
    plt.close(fig)

    # Chart 3: Repo-SBOM Missing PURL % vs Runtime/Dev Component Gap (all 16 repos)
    all_labels = [f"{r['repo'].split('/')[1]} ({r['ecosystem']})" for r in rows]
    y_all = np.arange(len(rows))
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12, 6.8), sharey=True)

    colors = {"go": "#0284c7", "pypi": "#ca8a04", "npm": "#dc2626", "maven": "#7c3aed"}
    bar_colors = [colors[r["ecosystem"]] for r in rows]

    ax1.barh(y_all, [r["syft_missing_purl_pct"] for r in rows], color=bar_colors, alpha=0.88)
    ax1.set_yticks(y_all)
    ax1.set_yticklabels(all_labels)
    ax1.invert_yaxis()
    ax1.set_xlabel("Syft Components Missing PURL (%)")
    ax1.set_title("SBOM Missing-PURL Blind Spot", fontweight="bold")
    ax1.grid(axis="x", linestyle=":", alpha=0.5)

    # Log-scale comparison of Syft repo components vs deps.dev/go.mod descendants
    syft_counts = [r["syft_total"] for r in rows]
    desc_counts = [max(r["descendants"], 0.5) for r in rows]
    ax2.barh(y_all - 0.18, syft_counts, height=0.35, color="#475569", label="Syft Repo Components")
    ax2.barh(y_all + 0.18, desc_counts, height=0.35, color="#3b82f6", label="Resolved Graph Descendants")
    ax2.set_xscale("log")
    ax2.set_xlabel("Component Count (Log Scale)")
    ax2.set_title("Repo-SBOM vs. Resolved Graph Divergence", fontweight="bold")
    ax2.grid(axis="x", linestyle=":", alpha=0.5)
    ax2.legend(loc="lower right", fontsize=8.5)

    fig.tight_layout()
    fig.savefig(CHART_DIR / "03_sbom_vs_graph_divergence.png", dpi=180)
    plt.close(fig)


def print_markdown_table(rows: list[dict]):
    print("\n| Repo | Eco | Root SC | Deps | Low<5 | Unk% | A: Bin | B: Min | C: Decay | D: [L, U] (Conf) |")
    print("| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |")
    for r in rows:
        root_s = f"{r['root_scorecard']:.1f}" if r["root_scorecard"] is not None else "N/A"
        b_min = f"{r['model_b_worst_link']:.1f}" if r["model_b_worst_link"] is not None else "—"
        c_dec = f"{r['model_c_depth_decayed']:.2f}" if r["model_c_depth_decayed"] is not None else "—"
        if r["model_d_lower_bound"] is not None:
            d_str = f"[{r['model_d_lower_bound']:.2f}, {r['model_d_upper_bound']:.2f}] ({r['model_d_confidence']})"
        else:
            d_str = "— (NO_DEPS)"
        flag = "FLAG" if r["model_a_binary_flag"] else "clean"
        print(
            f"| `{r['repo']}` | {r['ecosystem']} | {root_s} | {r['descendants']} | "
            f"{r['low_lt5_count']} | {r['unknown_pct']:.1f}% | {flag} | {b_min} | {c_dec} | {d_str} |"
        )


def main():
    summary = json.loads((DATA_DIR / "summary.json").read_text())
    results = []
    for item in summary:
        slug = item["repo"].replace("/", "__")
        rec = json.loads((RAW_DIR / f"{slug}.json").read_text())
        results.append(evaluate_repo(rec))

    (DATA_DIR / "ablation_results.json").write_text(json.dumps(results, indent=2))
    make_charts(results)
    print_markdown_table(results)
    print("\nSaved data/ablation_results.json and 3 charts in charts/.")


if __name__ == "__main__":
    main()
