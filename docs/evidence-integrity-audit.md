# BEAR Evidence Integrity & Reproducibility Audit

**Repository:** `damanknows/bear-risk-pilot` (base commit `8ecfbe90a667d2199f5a835f55ddeaa55b4482cc`)  
**Scope:** An **evidence-integrity audit of the pilot pipeline**—evaluating how collection, classification, and reconciliation choices affect what the benchmark appears to measure across a 16-repository cached pilot corpus (`Go`, `PyPI`, `npm`, `Maven`), local `GUAC v1.1.0` outputs, and `ossf/wg-bear` PR `#40` (`6c9c9627a680f4666213a3f9119bf33b3f126f09`). This audit examines measurement-pipeline reliability rather than claiming that BEAR's published risk measurements are wrong.

---

## 1. Abstract

Inherited supply-chain risk pipelines combine upstream dependency graphs (`deps.dev`), vulnerability batches (`OSV`), project hygiene scores (`OpenSSF Scorecard`), SBOM catalogs (`Syft`), and graph stores (`GUAC`). When collection failures, component-type mixtures, or package-identity reconciliation differences are collapsed into undifferentiated counts, pipeline outputs can blur what was actually measured.

This **evidence-integrity audit of the pilot pipeline** evaluates four dimensions—dependency graph status, OSV batch failure isolation, Scorecard completeness, and PURL/GUAC reconciliation—using a 16-repository multi-ecosystem corpus (`1,015` dependency descendants, `7,021` Syft SBOM components, `1,533` cached `deps.dev` responses), local `GUAC v1.1.0` GraphQL exports, and code/fixture verification against `ossf/wg-bear` PR `#40` (`6c9c962`). All empirical counts are strictly separated from deterministic synthetic fault-injection experiments and verified through a two-tier reproducibility setup (`reproducibility-manifest.json`, `reproducibility-manifest.schema.json`, and `22` offline regression tests).

---

## 2. Research Motivation

Recent WG-BEAR pilot prototypes have made substantial progress in separating direct from transitive risk and avoiding naive zero-imputation of missing Scorecards. However, at multi-ecosystem scale (`>100` dependencies per root), upstream APIs fail partially, deprecate endpoints (`google/deps.dev#427` graph retirement), paginate large vulnerability responses, omit optional JSON fields, and enforce ecosystem-specific casing rules. Explicit evidence-status tracking, component-type-specific denominators, and two-tier reproducibility contracts help maintainers separate true dependency posture from collection and reconciliation artifacts.

---

## 3. Relationship to Existing BEAR Investigations

Before designing this audit, we inspected `ossf/wg-bear` issues `#56`, `#60`, `#69`, `#71`, `#73`, `#77`, `#86`, PR `#40` (`6c9c962`), PR `#76`, and upstream `guacsec/guac#3361`:

| Upstream Item | Primary Focus | Relationship / Differentiation |
| :--- | :--- | :--- |
| `#69` | Sensitivity across 29 definitions of weak-dependency thresholds (`<3/4/5/9` and single checks) | Does not re-test threshold cutoffs; audits whether underlying graph/OSV/Scorecard inputs preserve failure vs. zero semantics. |
| `#73` | Dependency-depth truncation (`d<=1` vs. `d<=3` vs. `full`) | Does not study truncation cutoffs; audits whether unreachable (`depth=None`), empty, fallback, and unavailable graphs corrupt denominators. |
| `#77` | Fair reporting (separating 1-PR automatable gaps from solo-maintainer context) | Does not classify maintainer archetypes; audits payload completeness (`checks: null`, omitted `checks`, 404/429/5xx, casing). |
| `#86` | Version lag vs. `HEAD`-only Scorecard (`publishedAt`, `major_version_lag`) | Does not study release-age lag broadly; audits fallback-version provenance (`fastapi@0.99.1`) and missing collection timestamps. |
| `#56` & `guacsec/guac#3361` | GUAC CycloneDX `dependencies[]` order sensitivity & synthetic-root heuristic edges | Acknowledged as prior discovery; this audit contributes empirical quantification (`1,091` heuristic vs. `1,045` explicit edges) across our 3-SBOM GUAC ingest. |
| `#71` & PR `#76` | Cached transient HTTP errors replayed instead of retried on resume | Acknowledged for resume-time retry semantics; our distinct contribution is **per-entry OSV pagination/error isolation** and **preserving POST request/response evidence for auditability**. |
| `#60` | Missing Scorecard bounds `[L, U]`, Syft `ROOT` anchoring, API vs. CLI deltas, GUAC `1.7` friction | Shares `[L, U]` bounding as baseline context; adds component-type-specific denominators (`library`+`application` vs. `file` vs. `machine-learning-model`), ecosystem-stratified PURL casing, and a two-tier JSON-Schema manifest. |
| `PR #40` (`6c9c962`) | Depth-stratified pilot (`pilot.py`, `guac.py`) with Scorecard casing & npm Syft fixes | Audits remaining edge cases in `pilot.py` and `guac.py` (`collect()` `ValueError`, OSV batch-wide poisoning, `checks: null`, `partial_graph_roots`, `guac.py` hash/scope drops) and provides modular validated helpers + fixtures. |

---

## 4. Research Question

**RQ:** *To what extent can collection failures, missing evidence, and package-identity reconciliation errors distort what inherited supply-chain risk pipelines appear to measure?*

We decompose **RQ** into four sub-questions:
1. **Dependency graph collection integrity:** Can collectors and analyzers distinguish zero-dependency packages from unavailable, partial, fallback, malformed, and unreachable graphs?
2. **OSV batch-response integrity:** Do OSV `/v1/querybatch` handlers respect per-query pagination semantics, preserve audit evidence (`POST` request/response), and avoid invalidating valid sibling items?
3. **Scorecard observation completeness:** Are missing `checks`, `checks: null`, HTTP `404`/`429`/`5xx`, unmapped repositories, and repository casing mismatches kept distinct from `0` scores without crashing downstream aggregators?
4. **Package URL & GUAC/SBOM reconciliation:** Do ecosystem-specific PURL rules, component-type-specific denominators, and explicit-vs-heuristic GUAC edge separation preserve package identity, hashes, and dependency structure?

---

## 5. Dataset and Provenance

All raw datasets are preserved unmodified; exact checksums and tiers are recorded in [`reproducibility-manifest.json`](../reproducibility-manifest.json).

> **Prominent Disk-vs.-GUAC Artifact Discrepancy:** At `01:38` (`2026-12-11+05:30`), the three staged SBOMs (`ossf__scorecard`, `fastapi__fastapi`, `FasterXML__jackson-databind`) were regenerated as **CycloneDX `1.5`** and ingested into `GUAC v1.1.0`; those exact `1.5` blobs remain preserved in `guac/blobstore/` and are reflected in `guac/outputs/*.json`. Subsequently at `01:43:26`, `guac/ingest_sample/*.cdx.json` on disk was overwritten by copies of the **CycloneDX `1.7`** files from `data/sboms/`. The provenance table below tracks both explicitly so archived disk artifacts and ingested GUAC inputs are never confused.

| Dataset ID | Tier | Source | Provenance | Collection Timestamp | Tool / API Version | Evidence Status | Integrity & Discrepancy Notes |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `raw-16-repo-corpus` | Tier 1 (Portable, Git-tracked) | `deps.dev` v3 + `OSV` v1 + `Syft` + `go.mod` (`data/raw/*.json`) | Generated artifact | `null` (not persisted by collector) | Unrecorded in JSON | Partial | `9` `ok`, `4` `ok_gomod_fallback`, `3` `ok_fallback_version`; `1,015` descendants. Missing per-node OSV HTTP status, `next_page_token`, and Scorecard `checks`. |
| `guac-3-repo-outputs` | Tier 1 (Portable, Git-tracked) | `GUAC v1.1.0` GraphQL (`guac/outputs/*.json`) | Original response | `null` (not persisted in GraphQL JSON) | `guac@v1.1.0` (`postgres:16`, `nats:2.9.17`) | Successful | `0` GraphQL errors (`2,136` `IsDependency`: `1,045` explicit + `1,091` heuristic; `1,163` `CertifyVuln`; `115` `scorecards`). **Ingested from CycloneDX `1.5` blobs in `guac/blobstore/`, NOT the overwritten `1.7` files in `guac/ingest_sample/`.** |
| `portable-regression-fixtures` | Tier 1 (Portable, Git-tracked) | `tests/fixtures/**/*.json` | Generated artifact | N/A (deterministic fixtures) | Python `3.14` | Successful | Includes `portable_sample/sample_sbom.cdx.json` so fresh clones pass all `22` unit tests without `.gitignored` files. |
| `syft-16-sboms` | Tier 2 (Local `.gitignored` cache) | Syft directory scans (`data/sboms/*.cdx.json`) | Original response | `2026-12-11T01:26:41+05:30` .. `01:42:51+05:30` | `syft@1.57.2` (CycloneDX `1.7`) | Successful | SHA-256 verified locally (`7,021` components: `5,868` `library`, `243` `application`, `908` `file`, `2` `machine-learning-model`). Note `guac/ingest_sample/*.cdx.json` holds `1.7` copies of 3 of these files. |
| `depsdev-api-cache` | Tier 2 (Local `.gitignored` cache) | `deps.dev` v3 GET cache (`data/api_cache.json`) | Original response | `null` (not persisted by collector) | `deps.dev v3` via `requests@2.34.2` | Partial | `1,533` GET URLs (`16` packages, `57` `:dependencies`, `848` versions, `612` projects; `46` `null` 404 entries). Missing HTTP headers, timestamps, and all OSV POST responses. |

---

## 6. Methodology

1. **Forensic inventory:** Inspected every JSON, SBOM, Python script, and GUAC output file in `bear-risk-pilot` to recover timestamps, tool versions, schema versions, and missing metadata without fabricating absent values.
2. **Corpus-level empirical validation (`bear_audit/audit_pipeline.py`):** Evaluated the 16 `data/raw/*.json` files, 16 `data/sboms/*.cdx.json` files (when Tier 2 cache is present), `data/api_cache.json`, and 4 `guac/outputs/*.json` exports using explicit evidence-status validators (`bear_audit/evidence.py`).
3. **Code-level audit of `ossf/wg-bear` PR `#40` (`6c9c962`):** Read `pilot.py` (`805` lines) and `guac.py` (`180` lines) against OSV `/v1/querybatch` documentation and `purl-spec` ecosystem rules.

---

## 7. Failure-Injection Methodology

To test failure modes that did not appear (or were unrecorded) in the 16-repo cached run, we constructed deterministic, offline JSON fixtures under `tests/fixtures/` and executed them via `bear_audit/evidence.py` and `unittest`:

- **Graph status fixture matrix (`tests/fixtures/graph_cases.json`):** 8 synthetic cases covering `ok` non-empty, `ok` zero-dependency (`nodes=[SELF]`), `ok` with `nodes=[]`, `not_found`, unreachable orphan node (`depth=None`), node-level errors, out-of-range edge indices, and duplicate PURL nodes.
- **OSV 8-case batch matrix (`tests/fixtures/osv_batch_matrix.json`):** (1) all entries successful, (2) one item-level error, (3) one paginated item (`next_page_token`), (4) fewer results than requested, (5) more results than requested, (6) malformed JSON, (7) empty body / empty results, and (8) mixed 100-entry batch (`98` ok + `1` paginated + `1` item error).
- **Scorecard matrix (`tests/fixtures/scorecard_cases.json`):** missing `checks`, `checks: null`, empty `checks: []`, malformed check entries, HTTP `404`, HTTP `429`, HTTP `503`, unmapped repository, and repository mismatch.
- **PURL/GUAC reconciliation fixture (`tests/fixtures/purl_guac_cases.json` + `tests/fixtures/portable_sample/sample_sbom.cdx.json`):** `pkg:npm/JSONStream@1.3.5`, scoped `pkg:npm/@Scope/Pkg@2.0.0`, `pkg:pypi/typing_extensions@4.12.2`, `pkg:maven/org.hdrhistogram/HdrHistogram@2.2.2`, `pkg:golang/github.com/Abirdcfly/dupword@v0.1.8`, and mixed `library`/`application`/`file`/`machine-learning-model` components.

**Strict separation:** Synthetic fault-injection results test *pipeline behavior under controlled faults* and are **never** extrapolated as prevalence rates in live upstream traffic.

---

## 8. Empirical Findings

### 8.1 Dependency Graph Collection Integrity (Empirical + Code Audit)
- **Empirical fallback rate:** `7 of 16` (`43.75%`) repositories returned `graph_unavailable` on `deps.dev` `isDefault` versions (`4` Go modules + `fastapi`, `axios`, `junit5`), requiring `4` `go.mod` heuristic fallbacks (`depth` approximated to `1` or `2`) and `3` earlier-version fallbacks (including `fastapi@0.99.1` published `2023-07-02T16:04:01Z`, over 3 years before the `2026-12-11` collection).
- **Conflation of unavailable graphs with zero-dependency packages (`scripts/run_ablation.py`):** In `run_ablation.py:25-48`, `if total_desc == 0` assigns `"model_d_confidence": "NO_DEPS"` and `"descendants": 0`. Passing an unrecovered `graph_unavailable` record (`nodes=[]`) produces the exact same `NO_DEPS` classification as `lodash/lodash` (`0` dependencies).
- **Verified PR `#40` (`pilot.py`) graph gaps:** `collect()` (`pilot.py:515`) invokes `normalize_graph()` without catching `ValueError`, aborting multi-project collection on a single `status="ok", nodes=[]` response; `threshold_sensitivity` (`pilot.py:693-712`) excludes `graph_status="partial"` roots without reporting `partial_graph_roots` in the denominator accounting.

### 8.2 OSV Batch-Response Integrity & Evidence Boundaries
Per `OSV.dev` `/v1/querybatch` documentation, `next_page_token` is scoped per query (triggered when an individual query exceeds 1,000 vulnerabilities or the batch exceeds 3,000), and follow-up requests attach `page_token` only to the pending query object. Unlike `ossf/wg-bear` Issue `#71` / PR `#76` (which address re-trying cached transient HTTP errors on resume), our focus is **per-entry OSV pagination/error isolation** and **retaining raw POST request/response evidence for auditability**.

**OSV Evidence Status Table:**

| Claim / Observation | Evidence Status | Basis |
| :--- | :--- | :--- |
| `valid_osv_results()` invalidates an entire batch when any entry has an error or `next_page_token` (PR `#40` @ `6c9c962`, `pilot.py:408-420`) | **Verified from public code** | Direct inspection of `pilot.py:408-420, 539-546`. |
| Per-entry isolation retains valid sibling results under partial failure/pagination (`98/98` ok retained vs. `0/98` in a 100-entry mixed batch) | **Verified via deterministic synthetic fault injection** | `tests/test_osv_batch_isolation.py` (`8/8` cases passing). |
| Whether any of the `1,011` empty cached OSV results in the 16-repo corpus were affected by pagination | **Not established (not retrospectively auditable for pagination completeness)** | `run_benchmark.py` and `recover_graphs.py` did not persist OSV POST responses or `next_page_token`. |
| Whether the original 16-repo corpus contains `1,011` false-negative vulnerabilities | **Not established** | Zero evidence that empty `osv_ids` in `data/raw/*.json` represent missed vulnerabilities. |

### 8.3 Scorecard Observation Completeness (Empirical + Synthetic Matrix)
- **Empirical Scorecard coverage & casing:** Across `1,015` descendants, `850` have numeric Scorecards (`deps.dev /v3/projects`) and `165` (`16.26%`) are unknown (`53` unmapped `repo_status="unknown"`, `112` mapped repos without Scorecard). In `data/api_cache.json` (`612` unique project lookups), `81` returned HTTP 200 without `scorecard`, `1` returned HTTP 404 (`github.com/cue-lang/cue`), and **`23` (`3.76%`) had lowercase request keys differing from `scorecard.repository.name`** (e.g., `raynos/function-bind` -> `Raynos/function-bind`, `chalker/safer-buffer` -> `ChALkeR/safer-buffer`). `junit-team/junit5` mapped to `github.com/junit-team/junit-framework`, which had no `scorecard` in `deps.dev` (`root_scorecard: null`).
- **Verified PR `#40` check-field crashes (`pilot.py:680`, `guac.py:122`):** `pilot.py:680` executes `response.get("data", {}).get("checks", [])`—when `"checks": null`, it returns `None` and raises `TypeError`. `guac.py:122` indexes `card["data"]["checks"]`, raising `KeyError` on minimal Scorecards (`{"score": 7.0}`).

### 8.4 Component-Type-Specific SBOM Denominators & CycloneDX Spec Compatibility
Across all 16 Syft `v1.57.2` CycloneDX `1.7` SBOMs (`7,021` components total), missing PURLs vary sharply by CycloneDX `type`:

| CycloneDX Component `type` | Total Components | With PURL | Missing PURL | Missing Share within Type |
| :--- | ---: | ---: | ---: | ---: |
| `library` | `5,868` | `5,733` | `135` | `2.30%` |
| `application` | `243` | `243` | `0` | `0.00%` |
| **`library` + `application` (Package Denominator)** | **`6,111`** | **`5,976`** | **`135`** | **`2.21%`** |
| `file` | `908` | `0` | `908` | `100.00%` |
| `machine-learning-model` | `2` | `0` | `2` | `100.00%` |
| **All Components Combined** | **`7,021`** | **`5,976`** | **`1,045`** | **`14.88%`** |

Defining and reporting **component-type-specific denominators** (`library` + `application` separately from `file` and `machine-learning-model` artifacts) avoids inflating package PURL-gap metrics with non-package file digests (`908`) or test-fixture ML models (`2` inside `anchore/syft`).

Separately from component-type denominators, **CycloneDX `1.7` vs. `1.5`** is strictly a local `GUAC v1.1.0` ingestion compatibility constraint observed during our run: Syft `v1.57.2` defaults to CycloneDX `1.7`, which `GUAC v1.1.0` rejected (`no document processor registered for type: UNKNOWN`), whereas pinning `-o cyclonedx-json@1.5` ingested cleanly. This is a local `GUAC v1.1.0` compatibility observation, not an assumed upstream BEAR standard.

### 8.5 Mixed-Case PURL Stratification & GUAC Explicit vs. Heuristic Edges

#### Ecosystem-Stratified Mixed-Case PURL Analysis
Per the `purl-spec` standard, `golang` and `github` PURLs normalize `namespace` and `name` to lowercase; `pypi` names are case-insensitive (`[-_.]+` -> `-`); whereas **`maven` (`groupId`/`artifactId`) and legacy/scoped `npm` (`name`/`scope`) are case-sensitive**. Lowercasing therefore affects identity differently by ecosystem:

1. **Three GUAC-ingested SBOMs (`ossf/scorecard`, `fastapi`, `jackson-databind`) — `63` mixed-case occurrences (`58` unique):**

| Ecosystem | Mixed Occurrences (Unique) | `namespace`/`name` Mixed | `version`-Only Mixed | Original PURL Example | GUAC-Normalized PURL / Fields | Lookup Identity Outcome |
| :--- | ---: | ---: | ---: | :--- | :--- | :--- |
| `golang` | `57` (`53`) | `52` | `5` | `pkg:golang/github.com/Abirdcfly/dupword@v0.1.8` | `pkg:golang/github.com/abirdcfly/dupword@v0.1.8` (`ns=github.com/abirdcfly`, `name=dupword`) | Spec-compliant lowercase (`purl-spec` `golang` rule) |
| `github` | `5` (`4`) | `3` | `2` | `pkg:github/CodSpeedHQ/action@v5.8.0` | `pkg:github/codspeedhq/action@v5.8.0` (`ns=codspeedhq`, `name=action`) | Spec-compliant lowercase |
| `maven` | `1` (`1`) | `0` | `1` | `pkg:maven/tools.jackson.core/jackson-databind@3.4.0-SNAPSHOT` | `pkg:maven/tools.jackson.core/jackson-databind@3.4.0-SNAPSHOT` (`ns=tools.jackson.core`, `name=jackson-databind`, `ver=3.4.0-SNAPSHOT`) | Preserved (version-only `SNAPSHOT` uppercase retained) |

2. **All 16 Syft SBOMs — `669` mixed-case occurrences (`220` unique across 12 ecosystems), isolating the case-sensitive identity-risk subset:**
   - **Actual case-sensitive `namespace`/`name` risk subset:**
     - `maven`: `2` `ns`/`name` mixed-case PURLs in `apache__logging-log4j2.cdx.json` (`pkg:maven/org.hdrhistogram/HdrHistogram@2.2.2`, `pkg:maven/biz.aQute.bnd/biz.aQute.bnd.annotation@7.4.0`) + `24` `version`-only (`SNAPSHOT`/`HEAD`). Blindly lowercasing `HdrHistogram` risks coordinate mismatch against case-sensitive Maven resolvers.
     - `npm`: `1` `ns`/`name` mixed-case test-fixture PURL in `anchore__syft.cdx.json` (`pkg:npm/c0n-fab_u.laTION@7.7.7`) + `5` `version`-only in `colinhacks__zod.cdx.json`. Similarly, PR `#40` `guac.py:18, 25, 96-98` reproduces identity/hash loss when `joined_sbom()` joins lowercase `pkg:npm/jsonstream@1.3.5` against Syft's `pkg:npm/JSONStream@1.3.5` and when `ingestPackages` leaves scoped `@Scope` unlowercased relative to `pilot.purl()`.
   - **Spec-normalized / non-target ecosystems in the 16-SBOM scans:** `golang` (`100` occ / `68` uniq), `github` (`14` / `6`), `pypi` (`1` version-only), plus test-fixture/vendored entries in `anchore/syft` (`nuget: 439`, `cocoapods: 46`, `hackage: 25`, `generic: 6`, `ebuild: 4`, `luarocks: 1`, `cpan: 1`).

#### GUAC Explicit Dependency Edges vs. Heuristic Root-to-Component Edges
In `PR #40` (`6c9c962`, `guac.py:52-57`), `joined_sbom()` constructs a synthetic `metadata.component` of `type: "file"` (`bear-study-sample.json`) while `dependencies[]` contains observed package-graph edges without an explicit dependency entry for that synthetic root. As documented in **`ossf/wg-bear#56`** (and upstream `guacsec/guac#3361`), this triggers GUAC's documented heuristic root-to-component linking (`top-level package GUAC heuristic connecting to each file/package`), not a GUAC defect. Our local 3-SBOM GUAC `v1.1.0` ingest (`metadata.component.type = "file"` from Syft directory scans) quantifies the same separation:

| GUAC `IsDependency` Category | Edge Count | Share | Node-Type Pairs |
| :--- | ---: | ---: | :--- |
| **Explicit dependency edges** (`728` `deps.dev` + `317` `CDX BOM Dependency`) | **`1,045`** | `48.92%` | `pypi->pypi: 983`, `maven->maven: 61`, `golang->golang: 1` |
| **Heuristic root-to-component edges** (`top-level package GUAC heuristic`) | **`1,091`** | `51.08%` | `guac->golang: 640`, `guac->pypi: 167`, `guac->guac: 135`, `guac->github: 129`, `guac->maven: 20` |
| **Total `IsDependency` edges** | **`2,136`** | `100.00%` | All combined |

Excluding synthetic-root heuristic edges reduces `IsDependency` edge count by **`51.08%` (`2,136 -> 1,045`)** and removes all `135` `guac->guac` file edges and `129` `guac->github` workflow edges from dependency-graph totals.

---

## 9. Original-versus-Validated Comparison

Generated deterministically by `.venv/bin/python -m bear_audit.audit_pipeline` into [`data/audit_comparison.json`](../data/audit_comparison.json):

| Measurement | Original | Validated | Difference |
|---|---:|---:|---:|
| Successfully observed native `deps.dev` default graphs | `9` | `9` (`7` `ok` + `2` `ok_empty`) | `0` (empty separated from unavailable) |
| Partial or fallback dependency graphs (`go.mod` / prior version) | `7` | `7` (`FALLBACK_OR_PARTIAL`) | `0` (explicitly gated from full BFS) |
| Unavailable dependency graphs (initial pass -> recovered) | `0` (`7` pre-recovery) | `0` (`7` pre-recovery) | `0` (`run_ablation` no longer maps unavailable -> `NO_DEPS`) |
| OSV observations across graph descendants (auditability status) | `1,015` | `4` confirmed positives; `1,011` not retrospectively auditable | `1,011` lack cached OSV POST pagination/status proof |
| OSV observations lost through batch failure *(empirical / synthetic)* | not auditable *(empirical)*; `99/99` lost *(synthetic 100-batch)* | not auditable *(empirical)*; `0/99` lost *(synthetic 100-batch)* | `+99` retained in deterministic synthetic 100-batch |
| Scorecard observations (descendants) | `850` | `850` | `0` (`23/612` cached repos had casing diffs) |
| Unknown Scorecard observations (descendants) | `165` | `165` | `0` (`53` unmapped + `112` missing in `deps.dev`) |
| Successfully reconciled SBOM components (16 Syft CDX `1.7` scans) | `5,976` | `5,976` | `0` (`97.79%` of `6,111` `library`+`application` packages) |
| PURL-less SBOM components (overall vs. `library`+`application`) | `1,045` (`14.88%`) | `135` (`2.21%`) | `-910` (`908` `file` + `2` `machine-learning-model` separated) |
| GUAC `v1.1.0` `IsDependency` edges (total vs. explicit) | `2,136` | `1,045` | `-1,091` (`51.08%` heuristic root edges separated) |

---

## 10. Two-Tier Reproducibility & Verification Results

Reproducibility is split cleanly into two tiers:

1. **Tier 1 — Portable Verification (committed in Git, zero `.gitignored` files required):**
   - Covers `repos.json`, `data/raw/*.json`, `data/summary.json`, `data/ablation_results.json`, `guac/outputs/*.json`, `bear_audit/`, `tests/fixtures/**/*.json`, `reproducibility-manifest.schema.json`, and `reproducibility-manifest.json`.
   - Commands: `make test` (`22` offline unit/regression tests) and `make verify-portable` (regenerates ablation + [`data/portable_audit_summary.json`](../data/portable_audit_summary.json) and verifies schema + committed SHA-256 checksums).
   - Verified on a **clean simulated fresh clone** (`/tmp/bear-portable-check`) containing zero `.gitignored` files: `22/22` tests passing, `0` schema errors, `0` checksum errors, byte-identical `portable_audit_summary.json`.

2. **Tier 2 — Full-Corpus Reproduction (external / `.gitignored` local archive):**
   - Covers `data/sboms/*.cdx.json` (`16` Syft `v1.57.2` CycloneDX `1.7` directory scans, `~4.2 MiB`), `data/api_cache.json` (`1,533` `deps.dev` GET JSON entries, `~8.1 MiB`), and `guac/blobstore/` (`GUAC v1.1.0` ingested CycloneDX `1.5` blobs).
   - Acquisition: run `.venv/bin/python scripts/run_benchmark.py` followed by `.venv/bin/python scripts/recover_graphs.py` (cloning the 16 Apache-2.0/MIT/BSD/EPL upstream repos in `repos.json` under `data/repos/`), and run `guac/guac-postgres-compose.yaml` with `cyclonedx-json@1.5` inputs; verify locally via `make verify` (`0` schema errors, `0` checksum errors).

---

## 11. Threats to Validity

- **Internal validity:** Because `run_benchmark.py` did not persist OSV POST payloads or `next_page_token` fields, we cannot establish whether any of the `1,011` negative descendant OSV entries were paginated; they are marked not retrospectively auditable rather than false negatives.
- **External validity:** The 16 repositories are prominent projects chosen to exercise cross-ecosystem mechanics rather than a random ecosystem census; quantitative rates should not be generalized across entire package registries.
- **Construct validity:** `go.mod` fallback approximates dependency depth to `1` (direct) and `2` (`// indirect`), compressing deeper Go transitive chains.

---

## 12. Limitations

- `deps.dev /v3/projects` embeds only `overallScore` without per-check arrays, so check-level completeness on the 16-repo corpus could not be audited offline.
- `guac/ingest_sample/*.cdx.json` on disk was overwritten post-ingest (`01:43` `1.7` copies), though `guac/blobstore/` retains the ingested `1.5` blobs.
- No live `ossf/wg-bear` files were modified; PR `#40` (`6c9c962`) observations were verified against read-only snapshots and offline fixtures.

---

## 13. Recommendations for the BEAR Pilot Pipeline

1. **Adopt explicit `graph_evidence_status` enums and mutually exclusive denominators** (`eligible + below_threshold + partial_or_fallback + unavailable + malformed == total_roots`).
2. **Isolate OSV `/v1/querybatch` results per entry and cache raw POST request/response payloads** (including `next_page_token`) so negative results remain auditable.
3. **Report component-type-specific SBOM denominators** (`library` + `application` separately from `file` and `machine-learning-model` artifacts), and track CycloneDX `1.5` pinning strictly as a local `GUAC v1.1.0` ingestion requirement.
4. **Separate explicit GUAC `IsDependency` edges (`deps.dev` / `CDX BOM Dependency`) from synthetic-root heuristic edges**, and preserve case-sensitive PURL identity for `maven` and `npm` while applying spec-compliant normalization for `golang`, `github`, and `pypi`.
