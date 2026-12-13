# Live GUAC v1.1.0 Ingestion Notes

To verify the full 4-tool stack (`Syft -> GUAC -> OSV + Scorecard`) end-to-end across all 3 ecosystems, I ingested all **18 Syft SBOMs** (6 Go, 6 npm, 6 PyPI) into a local GUAC `v1.1.0` server (`guacgql --gql-backend=keyvalue --kv-store=memmap`) using `guacone collect files --add-vuln-on-ingest --add-depsdev-on-ingest`, then queried the GraphQL endpoint with `scripts/query_guac_q3.py` and compared all **194 shared dependencies** against our direct API results (`data/guac_comparison.csv`).

## Reproducing the Run

1. Download `guacgql` and `guacone` (`v1.1.0`) from https://github.com/guacsec/guac/releases/tag/v1.1.0 into `.tmp-guac/`.
2. Run:
   ```bash
   ./scripts/run_guac_check.sh
   ```
3. See `guac/queries.graphql` for the exact GraphQL queries used.

## Graph Totals (18 SBOMs Ingested)

- `HasSBOM`: 18
- `IsDependency`: 1,525
- `HasSourceAt`: 1,038
- `CertifyScorecard`: 535
- `CertifyVuln`: 921

![Direct Scorecard API vs GUAC v1.1.0 Scorecard Comparison](../charts/q3_shared_risk.png)

## Five Pipeline Issues Caught by Running GUAC Live

### 1. Syft v1.57.2 CycloneDX 1.7 rejected by released GUAC v1.1.0
Default `syft -o cyclonedx-json` emits `specVersion: "1.7"`. Released `guacone v1.1.0` bundles `cyclonedx-go v0.9.2`, so `cycloneDXTypeGuesser` fails to decode `1.7` and returns `DocumentUnknown`, rejecting **0 of 18** SBOMs. Pinning CycloneDX to `1.6` (or building GUAC from `main`, which uses `cyclonedx-go v0.12.0`) ingests all **18 of 18** cleanly.

### 2. Legacy `git://` URLs silently drop `debug` and 20 other npm repos (filed `guac#3362`, PR `#3363`)
In GUAC's `internal/client/depsdevclient/deps_dev_client.go`, both `collectAdditionalMetadata` (line 486) and `projectKey` (line 674) pass raw `deps.dev` `SOURCE_REPO` links straight to `helpers.VcsToSrc()`. Because `VcsToSrc` enforces SPDX `<vcs_tool>+<transport>://` syntax, bare `git://github.com/...` URLs are rejected (`scheme should be in format <vcs_tool>+<transport>, got git`). Across our npm SBOMs, this silently dropped **`HasSourceAt` and `CertifyScorecard` for 21 unique npm repositories**, including:
- **`debug`** (`git://github.com/debug-js/debug.git`, shared by 4 of 6 roots, direct Scorecard `2.8`)
- **`has-symbols`** (`git://github.com/inspect-js/has-symbols.git`, direct Scorecard `3.8`)
- **`balanced-match`** (`git://github.com/juliangruber/balanced-match.git`, direct Scorecard `5.4`)

I filed this upstream as https://github.com/guacsec/guac/issues/3362 and opened fix PR https://github.com/guacsec/guac/pull/3363 (normalizing `git://` to SPDX `git+git://` inside `depsdevclient` with offline unit tests, keeping `VcsToSrc` unchanged).

### 3. Stale Scorecard cache in GUAC (`deps.dev`) shifts threshold outcomes in both PyPI and Go
Every Scorecard ingested through `guacone --add-depsdev-on-ingest` had `timeScanned = 2026-08-24` (about 3.5 months older than live `api.securityscorecards.dev`). That lag flips packages across a `< 5.0` cutoff in both directions:

| Ecosystem | Package | Direct Scorecard API | GUAC `deps.dev` (`2026-08-24`) | Notes |
|---|---|---:|---:|---|
| PyPI | `python-dateutil` | 6.6 | 4.4 | Flips below `5.0` on stale cache |
| Go | `github.com/fatih/color` | 4.6 | 5.4 | Flips above `5.0` on stale cache |
| Go | `github.com/mattn/go-isatty` | 3.2 | 4.2 | +1.0 point drift (5/6 roots) |
| PyPI | `markupsafe` | 7.3 | 5.6 | -1.7 point gap |
| npm | `minimatch` | 6.1 | 5.6 | -0.5 point gap |
| PyPI | `click` (`pallets/click`) | `http_404` | 7.4 | Present in `deps.dev`, 404 on direct API |
| npm | `hasown` (`inspect-js/hasOwn`) | `http_404` | 4.0 | Direct API 404s on uppercase `hasOwn`; GUAC lowercases to `hasown` |

### 4. Canonical `go.googlesource.com` hosts lack Scorecards in GUAC
For core Go modules (`golang.org/x/net`, `golang.org/x/crypto`, `golang.org/x/sys`, `golang.org/x/text`, `google.golang.org/protobuf`), GUAC resolves `HasSourceAt` to `go.googlesource.com/*`, which has no Scorecard record in `deps.dev` even though OpenSSF Scorecard indexes the GitHub mirrors (`github.com/golang/*`).

### 5. Version-pinned OSV verified directly in GUAC GraphQL
GUAC's `CertifyVuln` preserved exact version-specific advisory sets: `npm/minimatch@10.2.6` received both advisories (`ghsa-c859-jr93-m5j4` and `ghsa-g3hv-75wg-m249`), while `npm/minimatch@11.0.12` received `novuln`. Meanwhile, GUAC's `depsdevclient` attaches `HasSourceAt` at the `PkgName` level, confirming the two-level Q3 model (`PkgName` for shared fan-in and source posture, `PkgVersion` for OSV vulnerabilities).
