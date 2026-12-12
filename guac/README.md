# Live GUAC v1.1.0 Ingestion Notes

To verify the full 4-tool stack (`Syft -> GUAC -> OSV + Scorecard`) end-to-end, I ingested all 12 Syft SBOMs into a local GUAC `v1.1.0` server (`guacgql --gql-backend=keyvalue --kv-store=memmap`) using `guacone collect files --add-vuln-on-ingest --add-depsdev-on-ingest`, then queried the GraphQL endpoint with `scripts/query_guac_q3.py` and compared all 31 shared dependencies against our direct REST API results (`data/guac_comparison.csv`).

## Reproducing the Run

1. Download `guacgql` and `guacone` (`v1.1.0`) from https://github.com/guacsec/guac/releases/tag/v1.1.0 into `.tmp-guac/`.
2. Run:
   ```bash
   ./scripts/run_guac_check.sh
   ```
3. See `guac/queries.graphql` for the exact GraphQL queries used.

## Graph Totals (12 SBOMs Ingested)

- `HasSBOM`: 12
- `IsDependency`: 714
- `HasSourceAt`: 276
- `CertifyScorecard`: 186
- `CertifyVuln`: 288 total (4 active OSV hits: 2 on `minimatch@10.2.6`, 2 on `glob@13.0.7`)

![Direct Scorecard API vs GUAC v1.1.0 Scorecard Comparison](../charts/q3_shared_risk.png)

## Four Pipeline Issues Caught by Running GUAC Live

### 1. Syft v1.57.2 CycloneDX 1.7 rejected by released GUAC v1.1.0
Default `syft -o cyclonedx-json` emits `specVersion: "1.7"`. Released `guacone v1.1.0` bundles `cyclonedx-go v0.9.2`, so `cycloneDXTypeGuesser` fails to decode `1.7` and returns `DocumentUnknown`, rejecting **0 of 12** SBOMs. Pinning CycloneDX to `1.6` (or building GUAC from `main`, which uses `cyclonedx-go v0.12.0`) ingests all **12 of 12** cleanly.

### 2. Legacy `git://` URLs silently drop `debug` and 20 other repos (`guac#2866`)
In GUAC's `depsdevclient`, `helpers.VcsToSrc()` rejects `git://github.com/...` URLs returned by `deps.dev` (`scheme should be in format <vcs_tool>+<transport>, got git`). Across our 12 SBOMs, this silently dropped **`HasSourceAt` and `CertifyScorecard` for 21 unique npm repositories**, including:
- **`debug`** (`git://github.com/debug-js/debug.git`, shared by 4 of 6 roots, direct Scorecard `2.8`)
- **`has-symbols`** (`git://github.com/inspect-js/has-symbols.git`, direct Scorecard `3.8`)
- **`balanced-match`** (`git://github.com/juliangruber/balanced-match.git`, direct Scorecard `5.4`)

Without checking the logs, GUAC GraphQL queries simply return no Scorecard for the single most-shared weak dependency in the npm sample.

### 3. Stale Scorecard cache in GUAC (`deps.dev`) shifts threshold outcomes
Every Scorecard ingested through `guacone --add-depsdev-on-ingest` had `timeScanned = 2026-08-24` (about 3.5 months older than live `api.securityscorecards.dev`). That lag changes risk classifications across a `< 5.0` cutoff:

| Package | Direct Scorecard API | GUAC `deps.dev` (`2026-08-24`) | Notes |
|---|---:|---:|---|
| `python-dateutil` | 6.6 | 4.4 | Flips across `< 5.0` threshold |
| `markupsafe` | 7.3 | 5.6 | -1.7 point gap |
| `mime-db` | 6.6 | 5.8 | -0.8 point gap |
| `minimatch` | 6.1 | 5.6 | -0.5 point gap |
| `click` (`pallets/click`) | `http_404` | 7.4 | Present in `deps.dev`, 404 on direct API |
| `hasown` (`inspect-js/hasOwn`) | `http_404` | 4.0 | Direct API 404s on uppercase `hasOwn`; GUAC lowercases to `hasown` |

### 4. Version-pinned OSV verified directly in GUAC GraphQL
GUAC's `CertifyVuln` matched our direct OSV batch results exactly: `npm/minimatch@10.2.6` received both advisories (`ghsa-c859-jr93-m5j4` and `ghsa-g3hv-75wg-m249`), while `npm/minimatch@11.0.12` received `novuln`. Meanwhile, GUAC's `depsdevclient` already attaches `HasSourceAt` at the `PkgName` level, confirming the two-level Q3 model (`PkgName` for shared fan-in and source posture, `PkgVersion` for OSV vulnerabilities).
