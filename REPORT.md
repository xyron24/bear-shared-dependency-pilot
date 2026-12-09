# Q3 Shared Transitive Dependencies: Pilot Findings

Snapshot date: December 9-10, 2026
Tools: Syft `v1.57.2`, OSV Batch API (`api.osv.dev`), PyPI/npm registries, OpenSSF Scorecard API (`api.securityscorecards.dev`)

## 1. Sample and Summary Numbers

To test Question 3 of the BEAR inherited supply chain risk study (whether unrelated projects converge on the same weak transitive dependencies), I scanned 12 widely used packages across two ecosystems:

- **PyPI (6):** `requests`, `flask`, `fastapi`, `boto3`, `pytest`, `mkdocs`
- **npm (6):** `express`, `axios`, `fastify`, `eslint`, `mocha`, `yargs`

| Metric | npm (6 roots) | PyPI (6 roots) | Total (12 roots) |
|---|---:|---:|---:|
| Unique transitive dependencies | 218 | 38 | 256 |
| Shared dependencies (2+ roots) | 24 | 7 | 31 |
| Shared dependencies with version splits | 7 (29%) | 1 (14%) | 8 (26%) |
| GitHub repo resolved (`HasSourceAt`) | 24 / 24 | 7 / 7 | 31 / 31 (100%) |
| Scorecard API returned a score | 16 / 24 | 6 / 7 | 22 / 31 (71%) |
| Scorecard API returned `404` | 8 / 24 (33%) | 1 / 7 (14%) | 9 / 31 (29%) |
| Scored shared deps below `5.0` | 8 / 16 (50%) | 0 / 6 (0%) | 8 / 22 (36%) |
| Median Scorecard score (scored deps) | 4.9 (2.3 - 7.9) | 8.0 (5.9 - 8.8) | - |
| Shared deps with active OSV hits | 1 | 0 | 1 |

Full datasets: `data/shared_inventory.csv` (all 256 deps) and `data/shared_weak_points.csv` (all 31 shared deps).

## 2. Finding 1: High Fan-In Meets Low Scorecard in npm

In the npm sample, the single most widely shared dependency (`debug`, pulled by 4 of the 6 unrelated roots) has one of the lowest Scorecard scores in the dataset (`2.8 / 10`). Across the 16 scored shared npm dependencies, half score below `5.0`, and all 8 of those have `Maintained <= 1`.

| Ecosystem | Package | Roots | Versions | Scorecard | Maintained | Code-Review | Branch-Protection | OSV Advisories |
|---|---|---:|---|---:|---:|---:|---:|---|
| npm | `debug` | 4 (`axios`, `eslint`, `express`, `mocha`) | `4.4.3` | 2.8 | 1 | 4 | 0 | 0 |
| npm | `ms` | 4 (`axios`, `eslint`, `express`, `mocha`) | `2.1.3` | 5.0 | 0 | 10 | -1 | 0 |
| npm | `fast-deep-equal` | 2 (`eslint`, `fastify`) | `3.1.3` | 2.3 | 0 | 2 | 0 | 0 |
| npm | `json-schema-traverse` | 2 (`eslint`, `fastify`) | `0.4.1`, `1.0.0` | 3.0 | 0 | 2 | 0 | 0 |
| npm | `get-intrinsic` | 2 (`axios`, `express`) | `1.3.0` | 3.8 | 0 | 0 | -1 | 0 |
| npm | `gopd` | 2 (`axios`, `express`) | `1.2.0` | 3.8 | 0 | 0 | -1 | 0 |
| npm | `has-symbols` | 2 (`axios`, `express`) | `1.1.0` | 3.8 | 0 | 0 | -1 | 0 |
| npm | `function-bind` | 2 (`axios`, `express`) | `1.1.2` | 4.5 | 0 | 1 | 0 | 0 |
| npm | `ajv` | 2 (`eslint`, `fastify`) | `6.15.0`, `8.20.0` | 4.8 | 0 | 8 | -1 | 0 |
| npm | `minimatch` | 2 (`eslint`, `mocha`) | `10.2.6`, `11.0.12` | 6.1 | 10 | 0 | 3 | 2 (on `10.2.6` only) |

By contrast, in this PyPI sample, all 6 scored shared dependencies (`packaging`, `idna`, `urllib3`, `markupsafe`, `python-dateutil`, `jinja2`) sit between `5.9` and `8.8` (median `8.0`).

One important caveat: a `Maintained = 0` score on tiny, stable utility packages (such as `ms` or `has-symbols`) can mean feature-complete code rather than abandonment. Overall scores work best as a screening signal alongside OSV and repo context, not as a list for blaming maintainers.

## 3. Finding 2: Version Splits Hide Shared Risk Unless Both Levels Are Tracked

Out of 31 shared packages across both ecosystems, **8 (26%) are pulled at different versions across roots**:

- **npm (7):** `ajv` (`6.15.0` vs `8.20.0`), `cookie` (`0.7.2` vs `2.0.2`), `ipaddr.js` (`1.9.1` vs `2.5.0`), `json-schema-traverse` (`0.4.1` vs `1.0.0`), `mime-db` (`1.52.0` vs `1.54.0`), `mime-types` (`2.1.35` vs `3.0.2`), and `minimatch` (`10.2.6` vs `11.0.12`)
- **PyPI (1):** `python-dateutil` (`2.9.0.post0` in `boto3` vs `4.0.0` in `mkdocs`)

`minimatch` shows why Q3 needs both package-level and version-level tracking at the same time:

- `mocha` resolves `pkg:npm/minimatch@10.2.6`, which returns **2 active OSV advisories** (`GHSA-c859-jr93-m5j4` and `GHSA-g3hv-75wg-m249`), even on a fresh install today and despite a `6.1` Scorecard score (`Maintained = 10`).
- `eslint` resolves `pkg:npm/minimatch@11.0.12`, which returns **0 OSV advisories**.

If an analysis groups only by exact versioned PURL (`PkgVersion`), all 8 version-split packages drop to `root_count = 1` and vanish as shared dependencies. On the other hand, if vulnerabilities are collapsed to the package name (`PkgName`), `eslint` gets falsely flagged for `10.2.6`'s advisories.

## 4. Finding 3: `HasSourceAt` Resolved 100%, Yet 29% Still Had No Scorecard

Every shared package in this sample (`31 / 31`) exposed a valid GitHub repository URL in PyPI or npm metadata. Even so, **9 of the 31 repos (29%) returned HTTP `404`** from the public OpenSSF Scorecard API:

- **npm (8):** `call-bind-apply-helpers`, `dunder-proto`, `es-define-property`, `es-errors`, `es-object-atoms`, `get-proto`, `hasown`, `math-intrinsics` (all shared between `axios` and `express`)
- **PyPI (1):** `pallets/click` (shared between `flask` and `mkdocs`)

Reporting Scorecard coverage alongside risk counts keeps those missing repos from looking like "no risk found."

## 5. Mapping This Model Into GUAC

In a full-scale study across hundreds of packages, CSV joins become hard to maintain. The same two-level logic maps directly onto GUAC's graph schema:

1. **Ingest Syft SBOMs** via `guacone collect files sboms/` to create `HasSBOM` and version-pinned `IsDependency` edges (`PkgVersion -> PkgVersion`).
2. **Keep `CertifyVuln` on `PkgVersion`** (from OSV) so `minimatch@10.2.6` and `minimatch@11.0.12` keep distinct advisory sets.
3. **Roll up Q3 blast radius and Scorecard via `PkgName -> HasSourceAt -> Src -> CertifyScorecard`**, counting distinct root `HasSBOM` targets that reach the same `PkgName` across any version.

Example GraphQL pattern for inspecting Scorecard posture on a resolved shared repository in GUAC:

```graphql
{
  scorecards(
    scorecardSpec: {
      source: { namespace: "github.com/debug-js", name: "debug" }
    }
  ) {
    source {
      namespaces { namespace names { name } }
    }
    scorecard {
      timeScanned
      aggregateScore
      checks { check score }
    }
  }
}
```

## 6. Limitations and Next Steps

- **Small sample size:** 12 roots is enough to validate the pipeline and surface real edge cases, not enough for ecosystem-wide generalizations.
- **Fresh lockfiles only:** Resolving fresh dependencies today produces far fewer OSV hits than real-world pinned lockfiles that have aged in production.
- **Next step:** Run this ingestion flow end-to-end against a local GUAC instance (`guacone collect` + OSV/Scorecard certifiers) on a larger stratified sample across ecosystems.
