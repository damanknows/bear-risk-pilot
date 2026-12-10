# bear-risk-pilot

Empirical pre-mentorship research pilot for the **OpenSSF Working Group on Best-Practice Evaluation, Analysis, and Research (WG-BEAR)** — investigating how high-Scorecard open-source repositories inherit supply-chain risk across **Go, PyPI, npm, and Maven** using **Syft**, **deps.dev**, **OSV**, **OpenSSF Scorecard**, and local **GUAC v1.1.0**.

> **Scope note:** This repository is an independent exploratory proof-of-work built alongside reviewing `ossf/wg-bear` closed draft PR #30 (unreviewed exploratory prototype) and open PR #40 (`6c9c962`), with full offline replay enabled via cached raw datasets.

---

## Headline Empirical Findings (16 Repositories · 4 Ecosystems · 1,015 Graph Descendants · 7,021 SBOM Components)

1. **High-Scorecard flagships inherit large weak tails:** `ossf/scorecard` (root `9.7`) inherits **82** dependencies scoring `< 5.0` (`19.7%` unknown), `sigstore/cosign` (`8.1`) inherits **92**, and `anchore/syft` (`8.0`) inherits **139**. In npm, `axios/axios` (`7.7`) has **36.0%** unknown Scorecards and a coverage-gated **upper bound of `4.81`**—meaning its inherited posture stays below `5.0` even if every unknown dependency scored `10.0`.
2. **Binary triggers collapse wildly different risk profiles:** A binary threshold rule (`score < 5.0` or any OSV hit) flags **9 of 14** repos with dependencies—treating `google/guava` (1 dependency at `4.7`, depth-decayed `6.84`, `100%` coverage) identically to `anchore/syft` (`139` dependencies `< 5.0`, depth-decayed `3.63`).
3. **Full-repo SBOMs suffer systemic PURL blind spots & dev-tool inflation:** Across 16 repos, **1,045 of 7,021 Syft components (`14.88%`)** lacked PURLs (peaking at `33.33%` in `google/guava` and `30.43%` in `FasterXML/jackson-databind`). Meanwhile, `colinhacks/zod` emitted **1,299** repo-level Syft components (`48` third-party OSV-matched packages) versus **0** `deps.dev` runtime descendants.
4. **Toolchain OSV noise replicates inside GUAC v1.1.0:** Ingesting 3 cross-ecosystem Syft SBOMs (`ossf/scorecard`, `fastapi`, `jackson-databind`) into PostgreSQL-backed **GUAC v1.1.0** produced **2,136** `IsDependency` edges, **1,163** `CertifyVuln` records, and **115** Scorecards—with **126 of 761** Go `CertifyVuln` records coming from `stdlib`/`go` rather than third-party modules.
5. **Default-version `deps.dev` graphs fail on 43.75% of roots:** `7 of 16` repos initially returned `graph_unavailable` on default versions (all 4 Go modules required `go.mod` fallback; `fastapi`, `axios`, and `junit5` required falling back to an earlier stable release).

---

## Visual Summary

### 1. Four-Model Inherited-Risk Ablation
![Inherited-Risk Ablation](charts/01_ablation_models.png)

### 2. Transitive Dependency Posture & Missing-Scorecard Blind Spots
![Descendant Posture](charts/02_descendant_posture.png)

### 3. Repo-SBOM Missing-PURL Blind Spots vs. Resolved Graph Divergence
![SBOM vs Graph Divergence](charts/03_sbom_vs_graph_divergence.png)

---

## Ablation Table (Offline Replay Across 16 Repositories)

* **Model A (`Bin`):** Binary trigger matching PR #40 (`any(score < 5.0)` or `any(osv)`).
* **Model B (`Min`):** Worst-link minimum across scored descendants.
* **Model C (`Decay`):** Depth-decayed weighted mean ($w = 0.5^{\text{depth}-1}$) across scored descendants minus a `-1.5` depth-decayed OSV penalty.
* **Model D (`[L, U]`):** Coverage-gated Scorecard posture interval (imputing unknowns at `0.0` for lower bound `L` and `10.0` for upper bound `U`; `LOW_CONFIDENCE` when unknown share `> 20%`).

| Repo | Eco | Root SC | Deps | Low<5 | Unk% | A: Bin | B: Min | C: Decay | D: [L, U] (Conf) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| `ossf/scorecard` | go | 9.7 | 228 | 82 | 19.7% | FLAG | 1.8 | 4.80 | [4.34, 6.51] (PARTIAL) |
| `sigstore/cosign` | go | 8.1 | 291 | 92 | 11.7% | FLAG | 1.8 | 5.86 | [5.05, 6.44] (PARTIAL) |
| `anchore/syft` | go | 8.0 | 338 | 139 | 14.8% | FLAG | 1.8 | 3.63 | [4.26, 5.95] (PARTIAL) |
| `prometheus/client_golang` | go | 7.2 | 24 | 9 | 25.0% | FLAG | 2.0 | 5.08 | [3.95, 6.17] (LOW_CONFIDENCE) |
| `psf/requests` | pypi | 8.2 | 4 | 0 | 25.0% | clean | 6.3 | 7.80 | [5.85, 8.35] (LOW_CONFIDENCE) |
| `fastapi/fastapi` | pypi | 7.1 | 5 | 0 | 0.0% | FLAG | 5.6 | 5.87 | [7.37, 7.37] (FULL) |
| `pallets/flask` | pypi | 7.1 | 6 | 0 | 16.7% | clean | 5.4 | 6.06 | [5.05, 6.72] (PARTIAL) |
| `pyca/cryptography` | pypi | 8.3 | 2 | 0 | 0.0% | clean | 5.1 | 5.37 | [5.37, 5.37] (FULL) |
| `expressjs/express` | npm | 8.5 | 67 | 23 | 20.9% | FLAG | 2.0 | 5.16 | [4.83, 5.47] (LOW_CONFIDENCE) |
| `axios/axios` | npm | 7.7 | 25 | 13 | 36.0% | FLAG | 2.0 | 3.95 | [3.38, 4.81] (LOW_CONFIDENCE) |
| `lodash/lodash` | npm | 7.5 | 0 | 0 | 0.0% | clean | — | — | — (NO_DEPS) |
| `colinhacks/zod` | npm | 5.1 | 0 | 0 | 0.0% | clean | — | — | — (NO_DEPS) |
| `FasterXML/jackson-databind` | maven | 7.8 | 2 | 0 | 0.0% | clean | 6.4 | 6.80 | [6.80, 6.80] (FULL) |
| `google/guava` | maven | 8.4 | 5 | 1 | 0.0% | FLAG | 4.7 | 6.84 | [6.84, 6.84] (FULL) |
| `apache/logging-log4j2` | maven | 9.0 | 14 | 0 | 28.6% | FLAG | 5.0 | 5.53 | [5.57, 7.65] (LOW_CONFIDENCE) |
| `junit-team/junit5` | maven | N/A | 4 | 0 | 25.0% | clean | 5.6 | 6.77 | [5.08, 7.58] (LOW_CONFIDENCE) |

*(Note: On OSV-affected roots like `anchore/syft`, `fastapi/fastapi`, and `apache/logging-log4j2`, Model C sits below Model D's lower bound because Model D isolates Scorecard coverage uncertainty while Model C applies the `-1.5` OSV penalty.)*

---

## Local GUAC v1.1.0 Integration Notes

All 4 GraphQL query exports are preserved in `guac/outputs/` (0 GraphQL errors) alongside `guac/queries.gql` and `guac/run_queries.fish`:

* **CycloneDX spec friction:** Syft `v1.57.2` defaults to CycloneDX `1.7`, which GUAC `v1.1.0` rejects (`no document processor registered for type: UNKNOWN`). Pinning `-o cyclonedx-json@1.5` resolves ingestion cleanly.
* **GraphQL v1.1.0 schema fields:** Scorecard queries require `aggregateScore` and `check` (rather than `overallScore` / `name`).
* **Exported graph counts (3-repo ingest):**
  * `01_ingested_packages.json`: `618` Go, `168` PyPI, `36` Maven, `66` GitHub, `123` GUAC package names.
  * `02_is_dependency.json`: `2,136` `IsDependency` edges (`1,091` top-level heuristic, `728` `deps.dev`, `317` CDX BOM).
  * `03_certify_vuln.json`: `1,163` `CertifyVuln` records (`126/761` Go records from `stdlib`/`go`).
  * `04_scorecards.json`: `115` OpenSSF Scorecard records.

---

## Quick Offline Replay (< 5 Seconds)

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install requests matplotlib pandas
make replay
```

See [DESIGN_NOTES.md](DESIGN_NOTES.md) for full answers to WG-BEAR's open methodological design questions, PR #40 code-audit findings, and limitations.
