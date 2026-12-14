# Q3 Shared Dependencies & Depth Study: Pilot Findings

Snapshot dates: December 9-12, 2026
Tools: Syft `v1.57.2`, OSV Batch API (`api.osv.dev`), PyPI/npm registries, `deps.dev`, OpenSSF Scorecard API (`api.securityscorecards.dev`), and live GUAC `v1.1.0`

## 1. Sample and Cross-Ecosystem Summary

To test Question 3 (shared weak points) and the Depth design question across multiple ecosystems, I scanned **18 widely used projects** across **3 ecosystems**:

- **Go (6):** `gin`, `cobra`, `gh-cli`, `helm`, `caddy`, `prometheus`
- **npm (6):** `express`, `axios`, `fastify`, `eslint`, `mocha`, `yargs`
- **PyPI (6):** `requests`, `flask`, `fastapi`, `boto3`, `pytest`, `mkdocs`

| Metric | Go (6 roots) | npm (6 roots) | PyPI (6 roots) | Total (18 roots) |
|---|---:|---:|---:|---:|
| Unique dependencies | 518 | 218 | 38 | 774 |
| Shared dependencies (2+ roots) | 163 | 24 | 7 | 194 |
| Shared deps with version splits | 86 (53%) | 7 (29%) | 1 (14%) | 94 (48%) |
| Depth: `transitive_only` (depth 2+) | 84 (52%) | 17 (71%) | 1 (14%) | 102 (53%) |
| Depth: `mixed` (direct + transitive) | 69 (42%) | 6 (25%) | 2 (29%) | 77 (40%) |
| Depth: `direct_only` (depth 1) | 10 (6%) | 1 (4%) | 4 (57%) | 15 (8%) |
| Direct Scorecard API scored | 139 / 163 | 16 / 24 | 5 / 7 | 160 / 194 (82%) |
| Scored shared deps below `5.0` | 39 / 139 (28%) | 8 / 16 (50%) | 0 / 5 (0%) | 47 / 160 (29%) |
| Median Scorecard (direct API) | 6.9 (2.0 - 9.4) | 4.9 (2.3 - 7.9) | 8.7 (6.6 - 8.8) | - |
| Shared deps with active OSV hits | 3 | 1 | 0 | 4 |

![Shared Dependencies Across Go, npm, and PyPI: Direct Scorecard vs GUAC v1.1.0](charts/q3_shared_risk.png)

Full datasets: `data/shared_inventory.csv` (774 deps), `data/shared_weak_points.csv` (194 shared deps), and `data/guac_comparison.csv` (Direct API vs. live GUAC `v1.1.0`).

## 2. Finding 1: High Fan-In Meets Low Scorecard in Go and npm

Across both Go and npm, widely shared utility packages frequently carry low Scorecard scores (`< 5.0`), even when imported by flagship repositories:

| Ecosystem | Package | Roots (Direct / Trans.) | Versions | Direct Scorecard | Maintained | OSV Advisories |
|---|---|---|---:|---:|---:|---|
| Go | `github.com/mattn/go-isatty` | 5 (`d=2, t=3`) | 2 | 3.2 | 0 | 0 |
| Go | `github.com/inconshreveable/mousetrap` | 4 (`d=1, t=3`) | 1 | 2.1 | 0 | 0 |
| Go | `github.com/cespare/xxhash/v2` | 4 (`d=2, t=2`) | 1 | 3.0 | 0 | 0 |
| Go | `github.com/mitchellh/copystructure` | 4 (`d=0, t=4`) | 1 | 3.2 | 0 | 0 |
| Go | `github.com/go-logr/stdr` | 4 (`d=0, t=4`) | 1 | 3.3 | 0 | 0 |
| Go | `go.opentelemetry.io/otel/sdk/log` | 2 (`d=0, t=2`) | 2 | 9.4 | 10 | 2 (on `v0.22.0` only) |
| npm | `debug` | 4 (`d=3, t=1`) | 1 | 2.8 | 1 | 0 |
| npm | `fast-deep-equal` | 2 (`d=1, t=1`) | 1 | 2.3 | 0 | 0 |
| npm | `json-schema-traverse` | 2 (`d=0, t=2`) | 2 | 3.0 | 0 | 0 |
| npm | `minimatch` | 2 (`d=2, t=0`) | 2 | 6.1 | 10 | 2 (on `10.2.6` only) |

One important caveat for fair reporting: a `Maintained = 0` score on small, stable utility packages (like `mousetrap`, `ms`, or `has-symbols`) often reflects feature-complete code rather than neglect. Scores should be paired with OSV status and ecosystem context, never used as a maintainer blame list.

## 3. Finding 2: Stopping at Depth 1 Misses Over Half of Shared Dependencies

Comparing direct (depth 1) vs. transitive (depth 2+) dependencies across all 194 shared packages directly answers the Depth design question:

- **102 of 194 shared dependencies (53%) are `transitive_only`** (71% in npm, 52% in Go, 14% in PyPI). Stopping at direct dependencies misses all 102 of them, including **21 low-Scorecard (`< 5.0`) transitive-only shared packages** (such as `copystructure`, `go-logr/stdr`, `modern-go/concurrent`, and `json-schema-traverse`).
- **Transitive risk is not only low-Scorecard packages:** `go.opentelemetry.io/otel/sdk/log` is 100% transitive-only (`d=0, t=2`), scores `9.4 / 10` on Scorecard (`Maintained = 10`), yet carries **2 active OSV advisories** (`GHSA-q7gw-24fr-5p69`, `GO-2026-6974`) on `v0.22.0`.

## 4. Finding 3: All 4 OSV-Affected Shared Packages Are Version-Split

Across the 194 shared dependencies, **94 (48%) appear at multiple versions across roots** (53% in Go, 29% in npm, 14% in PyPI). Notably, **all 4 of the 4 OSV-affected shared packages have cross-root version splits**:

- **`golang.org/x/net`** (5 Go roots, 4 versions): `v0.60.0` carries 4 active Go advisories (`GO-2026-6860`, `GO-2026-6866`, `GO-2026-7051`, `GO-2026-7052`), `v0.62.0` and `v0.63.0` carry 2, and the latest version carries 0.
- **`golang.org/x/crypto`** (5 Go roots, 3 versions): `v0.57.0` and `v0.58.0` carry `GO-2026-5932`; newer version carries 0.
- **`go.opentelemetry.io/otel/sdk/log`** (2 Go roots, 2 versions): `v0.22.0` carries 2 advisories; newer version carries 0.
- **`npm/minimatch`** (2 npm roots, 2 versions): `mocha` pulls `10.2.6` (2 active GHSAs) while `eslint` pulls `11.0.12` (0 advisories).

Grouping strictly by version-pinned PURL (`PkgVersion`) hides 48% of shared dependencies, while collapsing vulnerabilities onto `PkgName` falsely taints patched roots. In GUAC, tracking fan-in and `HasSourceAt` at `PkgName` while keeping `CertifyVuln` strictly on `PkgVersion` prevents both errors.

## 5. Live GUAC v1.1.0 Ingestion Findings

Ingesting all 18 Syft SBOMs into a live local GUAC `v1.1.0` server produced `1,525` `IsDependency` edges, `1,038` `HasSourceAt` mappings, `535` `CertifyScorecard` records, and `921` `CertifyVuln` records, and surfaced four concrete pipeline issues (full details in [guac/README.md](guac/README.md)):

1. **Syft `v1.57.2` CycloneDX `1.7` rejected (`0/18`)** by released `guacone v1.1.0` (`cyclonedx-go v0.9.2`) until pinned to `1.6`.
2. **Legacy `git://` URLs silently drop 21 npm repos** (including `debug`, `has-symbols`, and `balanced-match`) in GUAC's `depsdevclient`. Filed upstream as `guacsec/guac#3362` with fix PR `guacsec/guac#3363`. Running an apples-to-apples comparison of `main` (`b4de1c8`) vs. PR `#3363` (`2e5ac7f`) across all 18 raw CycloneDX `1.7` SBOMs (`scripts/compare_guac_pr3363.py`) drops `git://` parse errors from `26` to `0`, recovers `+26` `HasSourceAt` edges and `+20` net-new `CertifyScorecard` records (`data/guac_pr3363_recovered.csv`), and shows strong selection bias: **17 of the 20 recovered npm packages (85%) score `< 5.0`** (down to `1.6`), lowering `express` and `axios`'s GUAC minimum shared score from `3.8` to `2.6` (`debug`) and flipping `mocha` from `0` to `1` shared dep under `5.0`.
3. **Stale `deps.dev` Scorecard cache (`2026-08-24`)** flips both PyPI (`python-dateutil`: `6.6` -> `4.4`) and Go (`fatih/color`: `4.6` -> `5.4`) packages across a `5.0` cutoff.
4. **Canonical non-GitHub Go hosts (`go.googlesource.com/*`)** resolve `HasSourceAt` in GUAC for `golang.org/x/*` and `google.golang.org/protobuf` but return `no_scorecard` because OpenSSF Scorecard indexes the GitHub mirrors (`github.com/golang/*`).

## 6. Q2 Check: Do Well-Scored Roots Inherit Weak or Vulnerable Dependencies?

To connect the shared-dependency analysis back to Q2, `scripts/check_root_q2.py` fetches live OpenSSF Scorecards for all 18 root repositories and joins them against their `< 5.0` shared dependencies and version-pinned OSV hits (`data/root_q2_summary.csv`):

- **17 of 18 roots returned a Scorecard on their canonical GitHub slug** (`fastapi/fastapi` returns 404 on the Scorecard API while its former org slug `tiangolo/fastapi` scores `6.9`, illustrating org-rename missing data).
- **7 of 12 high-scoring roots (`>= 7.0`, 58%) inherit `< 5.0` or OSV-affected shared dependencies** (and **10 of 15** at `>= 6.0`, 67%):
  - **Go (4 of 4 `>= 7.0`):** `helm` (`9.2`) pulls 26 shared deps `< 5.0` (min `2.0`); `prometheus` (`8.8`) pulls 24; `caddy` (`8.3`) pulls 24 `< 5.0` plus 3 version-pinned OSV-affected shared deps (`x/crypto@v0.58.0`, `x/net@v0.62.0`, `otel/sdk/log@v0.22.0`); `gh-cli` (`7.4`) pulls 21 `< 5.0` plus `x/net@v0.63.0`.
  - **npm (3 of 4 `>= 7.0`):** `express` (`8.9`) and `axios` (`7.4`) each pull 5 shared deps `< 5.0` (min `2.8`, `debug`); `fastify` (`8.4`) pulls 3 `< 5.0` (min `2.3`, `fast-deep-equal`). At `>= 6.0`, `mocha` (`6.2`) pulls vulnerable `minimatch@10.2.6` while `eslint` (`6.6`) pulls clean `11.0.12`.
  - **PyPI (0 of 4 `>= 7.0`):** `requests` (`7.7`), `pytest` (`7.9`), `boto3` (`7.4`), and `flask` (`7.1`) had no `< 5.0` or OSV-affected shared deps in this snapshot (lowest shared dep was `python-dateutil` at `6.6` live, though GUAC's stale cache scored it `4.4`).
