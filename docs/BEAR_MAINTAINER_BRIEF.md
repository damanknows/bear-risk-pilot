# WG-BEAR Maintainer Brief: Evidence Integrity & Reproducibility Audit

**Research contribution:**  
This **evidence-integrity audit of the pilot pipeline** examines how collection failures, component-type mixtures, OSV batch handling, and PURL/GUAC reconciliation affect what inherited supply-chain risk pipelines appear to measure—rather than claiming BEAR's published risk measurements are wrong. Using the 16-repository cached corpus (`1,015` graph descendants, `7,021` Syft SBOM components), local `GUAC v1.1.0` GraphQL exports, and `ossf/wg-bear` PR `#40` (`6c9c962`), we separate verified empirical findings from deterministic synthetic fault injection and provide a two-tier offline verification suite (`22` regression tests + JSON-Schema manifest).

**Novelty:**  
This audit does **not** duplicate existing WG-BEAR investigations:
- `#69` tests 29 weak-dependency cutoffs; `#73` measures depth truncation; `#77` separates 1-PR automatable gaps from solo-maintainer context; `#86` measures release version lag vs. `HEAD` Scorecards.
- Relative to `#60` and `PR #40` (`6c9c962`), we add: (1) component-type-specific SBOM denominators (`library` + `application` vs. `file` vs. `machine-learning-model`), (2) ecosystem-stratified PURL casing analysis isolating `maven`/`npm` case-sensitivity risk from spec-compliant `golang`/`github` lowercasing, (3) empirical quantification separating GUAC's explicit edges (`1,045`) from synthetic-root heuristic edges (`1,091`, building on `ossf/wg-bear#56` / `guacsec/guac#3361`), and (4) per-entry OSV pagination/error isolation alongside raw POST evidence preservation (distinct from `#71` / PR `#76`'s resume-time HTTP retry).

**Evidence:**  
- **Verified from PR `#40` (`6c9c962`) code + synthetic fault injection:** `valid_osv_results()` invalidates an entire 100-entry batch when 1 entry has an error or `next_page_token` (`98/98` valid `ok` entries dropped in synthetic 100-batch vs. `98/98` retained with per-entry isolation); `"checks": null` raises `TypeError` in `pilot.py:680`; `guac.py` drops hashes on `JSONStream@1.3.5`, mismatches `@Scope/Pkg`, and crashes on omitted `checks`.
- **Verified empirically in 16-repo SBOMs & local GUAC `v1.1.0`:**
  - Across `7,021` Syft components (`library: 5,868`, `application: 243`, `file: 908`, `machine-learning-model: 2`), `908` `file` and `2` ML-model entries account for `910` of `1,045` missing PURLs; the `library` + `application` missing-PURL rate is `2.21%` (`135 / 6,111`).
  - Across the 3 GUAC-ingested SBOMs (`63` mixed-case PURLs: `57` `golang`, `5` `github`, `1` `maven` `3.4.0-SNAPSHOT`), GUAC lowercasing was spec-compliant for `golang`/`github` and preserved `3.4.0-SNAPSHOT`; real case-sensitive Maven identity risk (`HdrHistogram`, `biz.aQute.bnd`) appears in the full 16-SBOM set (`apache__logging-log4j2`).
  - In `02_is_dependency.json`, `1,091 / 2,136` (`51.08%`) edges are GUAC's documented heuristic root-to-component links (`ossf/wg-bear#56`), while `1,045` (`48.92%`) are explicit (`728` `deps.dev` + `317` `CDX BOM Dependency`).
- **Not established:** Whether any of the `1,011` empty cached OSV entries in `data/raw/*.json` were truncated by pagination, or contain false negatives (OSV POST responses were not cached).

**Impact:**  
- Separating `file` (`908`) and `machine-learning-model` (`2`) entries narrows the SBOM missing-PURL metric from `14.88%` (`1,045 / 7,021`) to `2.21%` (`135 / 6,111`) over `library` + `application`.
- Separating GUAC synthetic-root heuristic edges shifts `IsDependency` counts from `2,136` to `1,045` explicit edges (`-51.08%`).
- Per-entry OSV isolation retains `98/98` valid sibling entries under deterministic 1-item pagination/error injection.

**Reproducibility:**  
Yes—two explicit tiers, verified on a clean fresh clone without `.gitignored` files:
- **Tier 1 (Portable, committed in Git):** `make test` (`22` regression tests) and `make verify-portable` (zero `.gitignored` caches required).
- **Tier 2 (Full local archive):** `make verify` verifies committed artifacts plus local `.gitignored` `data/sboms/` and `data/api_cache.json` checksums.

**Limitations:**  
- `data/api_cache.json` lacks OSV POST responses, HTTP headers, and timestamps; `deps.dev /v3/projects` omits Scorecard `checks` arrays.
- `guac/ingest_sample/*.cdx.json` on disk was overwritten post-ingest (`1.7`), while `guac/blobstore/` retains the ingested `1.5` blobs.

**Suggested next step:**  
Maintainers should decide whether BEAR's shared collection contract will (1) mandate caching OSV POST requests/responses and per-entry pagination state, (2) standardize **component-type-specific SBOM denominators** (`library` + `application` reported separately from `file` and `machine-learning-model`), and (3) require explicit separation between GUAC `CDX BOM Dependency` / `deps.dev` edges and synthetic-root heuristic edges.
