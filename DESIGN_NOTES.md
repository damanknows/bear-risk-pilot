# WG-BEAR Design Notes: Measuring Inherited Supply-Chain Risk

These design notes synthesize empirical observations from three sources completed ahead of the OpenSSF Winter–Spring 2027 LFX Mentorship:

1. **16-repository dual-ingestion benchmark** (`data/raw/*.json`) spanning Go, PyPI, npm, and Maven (`1,015` resolved graph descendants, `7,021` Syft SBOM components).
2. **PostgreSQL-backed GUAC v1.1.0 ingestion & GraphQL verification** (`guac/outputs/`) across Go, PyPI, and Maven SBOMs.
3. **Code and data audit of `ossf/wg-bear` PR #40 (`6c9c962`)** (building on closed unreviewed draft PR #30), aligned with related community investigations including `#56` / `guacsec/guac#3361` (GUAC CycloneDX entry-order & synthetic-root heuristic edges), `#71` / PR `#76` (resume-time retry of cached transient HTTP errors), and `#73` (depth truncation).

---

## Q1. What Should Serve as the Primary Dependency Graph Source — `deps.dev`, Lockfiles, or Repo SBOMs?

**Recommendation:** Anchor consumer-facing inherited risk on **registry/manifest-resolved runtime graphs** (with explicit lockfile/manifest fallback when `deps.dev` lacks a graph), and keep **repo-level Syft SBOMs strictly separated** as a build/workspace hygiene signal rather than mixing the two.

* **Why `deps.dev` alone is insufficient:** `7 of 16` repositories (`43.75%`) returned `graph_unavailable` on their `isDefault` version—all 4 Go modules required `go.mod` fallback, and 3 (`fastapi`, `axios`, `junit5`) required falling back to an earlier stable release.
* **Why repo-level Syft SBOMs cannot substitute for runtime graphs:**
  * **Dev/workspace pollution:** `colinhacks/zod` produced `1,299` Syft components (`48` third-party OSV-matched packages) despite having **`0` runtime descendants** on `deps.dev`. Conflating repository tooling with consumer-inherited dependencies produces severe false positives.
  * **Component-type mixing in raw missing-PURL counts:** Across the 16 repos, `1,045 of 7,021` Syft components (`14.88%`) lacked PURLs (`908` `file`, `2` `machine-learning-model`, `135` `library`). Separating non-package artifacts from `library` + `application` (`6,111` total) yields a `2.21%` package missing-PURL rate (`135 / 6,111`), concentrated in `anchore/syft` test fixtures (`101`). Even when Syft is used only as a presence check (`syft_observed`), unmapped library components vanish before OSV or Scorecard lookups execute.
* **GUAC v1.1.0 compatibility & reconciliation:** Syft `v1.57.2` defaults to CycloneDX `1.7`, which local `GUAC v1.1.0` rejected (`UNKNOWN` document processor); pinning `cyclonedx-json@1.5` resolved this local ingestion constraint. Additionally, pipelines targeting GUAC must use ecosystem-aware PURL reconciliation (preserving case-sensitive `maven` `groupId`/`artifactId` like `HdrHistogram` and legacy/scoped `npm` like `JSONStream@1.3.5` and `@Scope/Pkg` while applying spec-compliant lowercasing to `golang`/`github`/`pypi`) and separate explicit edges from synthetic-root heuristic edges (`#56` / `guacsec/guac#3361`).

---

## Q2. How Should Missing Data (Unmapped Repos, Missing Scorecards, 404s) Be Modeled?

**Recommendation:** Never impute missing Scorecards as `0.0` (consistent with PR #40's `unknown_scores` isolation), and **never report a point estimate without coverage-gated interval bounds $[L, U]$ and a confidence label**.

* **Missingness is large enough to invert decisions:** `6 of 14` repositories with dependencies exceeded `20%` unknown Scorecards (`axios` `36.0%`, `logging-log4j2` `28.6%`, `client_golang`/`requests`/`junit5` `25.0%`, `express` `20.9%`).
* **Missingness steepens with graph depth:** Inspecting PR #40's `example/dataset.json` for `express@5.3.0` shows scored coverage collapsing from **96.4% (`27/28`) at depth 1** to **88.9% (`16/18`) at depth 2** and **33.3% (`7/21`) at depths 3–6**, while the low-score share among *scored* dependencies climbs from `22.2%` to `85.7%`. Raw `by_depth` counts without per-depth bounds make deep layers look artificially quieter.
* **What interval bounds $[L, U]$ unlock:**
  * On `axios/axios` (`36.0%` unknown), `[L, U] = [3.38, 4.81]` proves inherited posture is `< 5.0` **even under maximally optimistic missingness**.
  * On `psf/requests` (`25.0%` unknown, `0` low-scoring deps), `[L, U] = [5.85, 8.35]` confirms safety stays above `5.0` even under worst-case missingness, while still flagging `LOW_CONFIDENCE`.
* **Recoverable attribution gaps (PR #40 audit):**
  * **Provenance-weighted `SOURCE_REPO` resolution:** Weighting `SLSA_ATTESTATION` equally with `UNVERIFIED_METADATA` marks a package `"ambiguous"` whenever a stale manifest points to an old fork. Verified attestations should take precedence over unverified metadata.
  * **Transferred repositories & `GetProject` vs. Scorecard API divergence:** Strict case-insensitive equality rejects renamed/transferred repos (e.g., `pillarjs/iconv-lite` returns `404` while pre-transfer `ashtuchkin/iconv-lite` holds a `5.8` Scorecard in `deps.dev`). Additionally, 4 same-cased repos in PR #40's `example/dataset.json` (`pallets/click`, `pallets/werkzeug`, `pillarjs/parseurl`, `pallets/jinja`) returned `404` on `api.securityscorecards.dev` despite holding `2026-08-24` Scorecards in `deps.dev GetProject`. Pipelines should record source provenance (`scorecard_api` vs. `depsdev_getproject`) rather than silently dropping cached scores.

---

## Q3. How Should Transitive Risk Be Aggregated (Binary Thresholds vs. Weighted Models)?

**Recommendation:** Report **paired, orthogonal metrics** rather than collapsing posture and active vulnerabilities into a single binary flag:

1. **Depth-decayed Scorecard posture with coverage bounds $[L, U]$** ($w(d) = 0.5^{d-1}$), separating structural maintainer hygiene from missing-data uncertainty.
2. **Active vulnerability burden** (OSV-matched third-party packages stratified by depth), kept visibly separate from toolchain/runtime advisories.

* **Why binary triggers fail at scale:** Under Model A, `9 of 14` repos with dependencies flag identically—equating `google/guava` (1 dependency at `4.7`, depth-decayed `6.84`, `0%` unknown) with `anchore/syft` (`139` dependencies `< 5.0`, depth-decayed `3.63`) and `ossf/scorecard` (`82` dependencies `< 5.0`, depth-decayed `4.80`).
* **Why worst-link minimum (`Model B`) collapses across large graphs:** Every Go flagship (`scorecard`, `cosign`, `syft`) hits the exact same `1.8` floor, erasing meaningful structural differences (`cosign` weighted `5.86` vs. `syft` `3.63`).
* **Why separating OSV from Scorecard bounds matters:** On `fastapi/fastapi` (`[7.37, 7.37]` FULL coverage, `0` low-scoring deps) and `apache/logging-log4j2` (`[5.57, 7.65]`, `0` low-scoring deps), Model C (`5.87` and `5.53`) drops below the Scorecard band specifically because of 1 active OSV descendant—distinguishing an actionable CVE from chronic maintainer neglect.

---

## Q4. How Should Toolchain & Runtime Advisories (e.g., Go `stdlib`) Be Handled?

**Recommendation:** Bucket runtime/toolchain identifiers (`pkg:golang/stdlib`, `pkg:golang/toolchain`) into a **dedicated `runtime_toolchain` stratum** rather than merging them into third-party inherited risk.

* In the `ossf/scorecard` Syft probe, `pkg:golang/stdlib@1.18.3` alone accounted for **121 of 126 OSV hits** (versus `4` third-party Go modules); in `anchore/syft`, toolchain hits totaled **136**.
* Inside **GUAC v1.1.0**, `CertifyVuln` reproduced the exact same skew: **126 of 761 Go vulnerability records** came from `stdlib`/`go`.
* Even when deduplicating by distinct package version (as in PR #40's `osv_matched_dependencies`), a single unseparated `stdlib` node still flips any binary root-level trigger (`threshold_sensitivity`) regardless of how clean third-party dependencies are.

---

## Q5. What Pipeline Reliability Safeguards Are Needed Before Scaling Past Pilot Samples?

Auditing `ossf/wg-bear` PR #40 (`6c9c962`) surfaced concrete failure modes that remain invisible on 3-project samples (`80` packages) but break multi-ecosystem studies (`>100` packages):

1. **Per-entry OSV batch isolation & evidence retention:** Rejecting an entire 100-package `/v1/querybatch` response when *one* entry returns `next_page_token` or an error drops up to `99` valid siblings to `"unknown"` (`valid_osv_results()` in PR `#40` @ `6c9c962`). Distinct from `#71` / PR `#76` (which retry cached transient HTTP errors on resume), each OSV entry should be isolated independently and raw POST request/response bodies persisted so negative results remain retrospectively auditable.
2. **Non-fatal malformed/empty graph handling:** `collect()` must catch `ValueError` from `normalize_graph()` on `status="ok", nodes=[]` responses so one broken upstream payload never aborts an entire multi-project run.
3. **Explicit denominator accounting:** Exclude-counters in `threshold_sensitivity` should report `partial_graph_roots` alongside `unavailable_graph_roots` so researchers can verify `eligible + partial + unavailable + below_threshold == total_roots`.

---

## Explicit Limitations of This Pilot

* **Go fallback depth approximation:** Because `deps.dev` returned `graph_unavailable` for all 4 Go modules, `recover_graphs.py` parsed `go.mod` directly—assigning direct requires `depth=1` and `// indirect` requires `depth=2` rather than exact multi-hop BFS depths (`depth >= 3`).
* **Sample size & selection bias:** The 16 repositories represent high-visibility projects across four ecosystems chosen to stress-test cross-ecosystem mechanics, not a randomized ecosystem census.
* **Temporal alignment:** Scorecard ratings reflect current repository state at scan time rather than historical posture at the exact release publication date of each dependency version.
