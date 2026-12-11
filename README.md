# bear-risk-pilot

Empirical pre-mentorship research pilot for the **OpenSSF BEAR (Belonging, Empowerment, Allyship, and Representation) Working Group** — investigating how high-Scorecard open-source repositories inherit supply-chain risk across **Go, PyPI, npm, and Maven** using **Syft**, **deps.dev**, **OSV**, **OpenSSF Scorecard**, and local **GUAC v1.1.0**.

> **Scope note:** This repository is an independent exploratory proof-of-work and **evidence-integrity audit of the pilot pipeline** built alongside reviewing `ossf/wg-bear` closed draft PR #30 and open PR #40 (`6c9c962`) (and related threads `#56`, `#60`, `#69`, `#71`/`#76`, `#73`, `#77`, `#86`), with two-tier offline verification enabled via committed fixtures and cached raw datasets.

---

## Headline Empirical Findings (16 Repositories · 4 Ecosystems · 1,015 Graph Descendants · 7,021 SBOM Components)

1. **High-Scorecard flagships inherit large weak tails:** `ossf/scorecard` (root `9.7`) inherits **82** dependencies scoring `< 5.0` (`19.7%` unknown), `sigstore/cosign` (`8.1`) inherits **92**, and `anchore/syft` (`8.0`) inherits **139**. In npm, `axios/axios` (`7.7`) has **36.0%** unknown Scorecards and a coverage-gated **upper bound of `4.81`**—meaning its inherited posture stays below `5.0` even if every unknown dependency scored `10.0`.
2. **Binary triggers collapse wildly different risk profiles:** A binary threshold rule (`score < 5.0` or any OSV hit) flags **9 of 14** repos with dependencies—treating `google/guava` (1 dependency at `4.7`, depth-decayed `6.84`, `100%` coverage) identically to `anchore/syft` (`139` dependencies `< 5.0`, depth-decayed `3.63`).
3. **Full-repo SBOMs mix component types & dev-tool artifacts:** Across 16 repos (`7,021` Syft components: `5,868` `library`, `243` `application`, `908` `file`, `2` `machine-learning-model`), raw PURL-less entries total `1,045` (`14.88%`), but `908` are `file` artifacts and `2` are ML-model fixtures—leaving **`135 / 6,111` (`2.21%`)** missing PURLs across `library` + `application` packages. Meanwhile, `colinhacks/zod` emitted **1,299** repo-level Syft components (`48` third-party OSV-matched packages) versus **0** `deps.dev` runtime descendants.
4. **Toolchain OSV skew & heuristic vs. explicit edges in local GUAC `v1.1.0`:** Ingesting 3 Syft directory SBOMs (`ossf/scorecard`, `fastapi`, `jackson-databind`) into PostgreSQL-backed **GUAC v1.1.0** produced **1,045 explicit `IsDependency` edges** (`728` `deps.dev` + `317` `CDX BOM Dependency`) alongside **1,091 heuristic root-to-component edges** triggered by Syft's `file` root metadata (`ossf/wg-bear#56` / `guacsec/guac#3361`), **1,163** `CertifyVuln` records (**126 of 761** Go records from `stdlib`/`go`), and **115** Scorecards.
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

* **Local GUAC `v1.1.0` CycloneDX compatibility:** Syft `v1.57.2` defaults to CycloneDX `1.7`, which local `GUAC v1.1.0` rejected (`no document processor registered for type: UNKNOWN`). Pinning `-o cyclonedx-json@1.5` resolved local ingestion (an observed `GUAC v1.1.0` constraint, not an upstream WG-BEAR standard; note `guac/blobstore/` retains the ingested `1.5` blobs while `guac/ingest_sample/*.cdx.json` holds `1.7` copies).
* **GraphQL v1.1.0 schema fields:** Scorecard queries require `aggregateScore` and `check` (rather than `overallScore` / `name`).
* **Exported graph counts (3-repo ingest):**
  * `01_ingested_packages.json`: `618` Go, `168` PyPI, `36` Maven, `66` GitHub, `123` GUAC package names.
  * `02_is_dependency.json`: `2,136` total `IsDependency` edges — **`1,045` explicit** (`728` `deps.dev`, `317` `CDX BOM Dependency`) + **`1,091` heuristic** (`top-level package GUAC heuristic`).
  * `03_certify_vuln.json`: `1,163` `CertifyVuln` records (`126/761` Go records from `stdlib`/`go`).
  * `04_scorecards.json`: `115` OpenSSF Scorecard records.

---

## Two-Tier Offline Reproducibility (Zero Network / Zero API Keys)

### Tier 1 — Portable Verification (Clean Fresh Clone, No `.gitignored` Caches Needed)
Runs solely on Git-tracked assets (`data/raw/*.json`, `data/summary.json`, `data/ablation_results.json`, `guac/outputs/*.json`, `tests/fixtures/**`):
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install requests matplotlib pandas
make verify-portable   # runs ablation replay + 22 regression tests + portable audit & schema/SHA-256 checks
```

### Tier 2 — Full-Corpus Reproduction (Local Archive / External Caches)
Includes `.gitignored` `data/sboms/*.cdx.json` (`syft@1.57.2` directory scans of the 16 Apache-2.0/MIT/BSD/EPL repos in `repos.json`), `data/api_cache.json` (`deps.dev v3`), and `guac/blobstore/`. To regenerate from scratch: `make benchmark && make recover`, then `make verify` to check all Tier 1 + Tier 2 SHA-256 checksums.

See [DESIGN_NOTES.md](DESIGN_NOTES.md), [docs/evidence-integrity-audit.md](docs/evidence-integrity-audit.md), and [docs/BEAR_MAINTAINER_BRIEF.md](docs/BEAR_MAINTAINER_BRIEF.md) for the full evidence-integrity audit, PR #40 code-audit findings, and maintainer summary.
