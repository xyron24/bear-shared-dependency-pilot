# BEAR Inherited Risk - Shared Dependency & Depth Pilot

Exploratory pilot testing **Q1 (per-check Scorecard gaps)**, **Q2 (well-scored roots vs. inherited risk)**, **Q3 (shared weak dependencies)**, and **dependency depth (direct vs. transitive)** for the OpenSSF BEAR inherited supply chain risk study across three ecosystems using Syft, OSV, OpenSSF Scorecard, and a live local GUAC `v1.1.0` server.

## Sample (18 projects across 3 ecosystems)

- **Go (6):** `gin`, `cobra`, `gh-cli`, `helm`, `caddy`, `prometheus`
- **npm (6):** `express`, `axios`, `fastify`, `eslint`, `mocha`, `yargs`
- **PyPI (6):** `requests`, `flask`, `fastapi`, `boto3`, `pytest`, `mkdocs`

## Usage

### 1. Generate Syft SBOMs

Requires `syft` (tested with `v1.57.2`), `python3`, `npm`, and `gh`:

```bash
./scripts/generate_sboms.sh
```

Notes from generating the SBOMs:
- For **PyPI**, scanning a raw virtual environment caused Syft to include `pip` itself (and its bundled `.exe` launchers), which would make `pip` look like a shared dependency across every Python project. Scanning `pip freeze > requirements.txt` avoids that noise.
- For **npm**, each package is resolved with `npm install --package-lock-only` and scanned directly via `syft file:package-lock.json`.
- For **Go**, each repository's `go.mod` is fetched and scanned via `syft file:go.mod`, with direct vs. `// indirect` lines preserved in `data/direct_deps.json`.

### 2. Count shared dependencies, version splits, and depth roles

```bash
python3 scripts/parse_shared.py
```

Parses all 18 CycloneDX SBOMs, classifies every shared dependency as `direct_only`, `mixed`, or `transitive_only` using `data/direct_deps.json`, and writes `data/shared_inventory.csv` (774 unique dependencies, 194 shared across 2+ roots).

### 3. Enrich shared dependencies with OSV and Scorecard

```bash
python3 scripts/enrich_risk.py
```

Queries OSV batch API per exact PURL across all 194 shared dependencies (310 PURLs), resolves upstream GitHub repositories, fetches OpenSSF Scorecard scores, and writes `data/shared_weak_points.csv`.

### 4. Run live GUAC v1.1.0 ingestion and compare with direct APIs

```bash
./scripts/run_guac_check.sh
```

Ingests all 18 SBOMs into a local in-memory GUAC `v1.1.0` server (`--add-vuln-on-ingest --add-depsdev-on-ingest`), queries the live GraphQL endpoint via `scripts/query_guac_q3.py`, and writes `data/guac_comparison.csv`. Running this live surfaced the `git://` `SOURCE_REPO` drop in `depsdevclient`, reported in `guacsec/guac#3362` with fix PR `guacsec/guac#3363`. To reproduce the exact `main` (`b4de1c8`) vs. PR `#3363` (`2e5ac7f`) GraphQL comparison across all 18 CycloneDX `1.7` SBOMs (recovering `+26` `HasSourceAt` edges and `+20` Scorecards, `17/20` under `5.0`), run `python3 scripts/compare_guac_pr3363.py`.

### 5. Check Q2 (root project Scorecards vs. inherited shared deps) and run offline tests

```bash
python3 scripts/check_root_q2.py
python3 -m unittest discover -s tests -v
```

Fetches live OpenSSF Scorecards for all 18 root projects, joins them against `< 5.0` shared dependencies and version-pinned OSV hits (`data/root_q2_summary.csv`), and verifies PURL normalization, depth classification, and version-split OSV parsing offline (also run in CI via `.github/workflows/test.yml`).

## Findings and Data

![Shared Dependencies Across Go, npm, and PyPI: Direct Scorecard vs GUAC v1.1.0](charts/q3_shared_risk.png)

- Summary report (Q1-Q3, depth, version splits, and Q2 root check): [REPORT.md](REPORT.md)
- Live GUAC v1.1.0 ingestion notes and queries: [guac/README.md](guac/README.md), [guac/queries.graphql](guac/queries.graphql)
- Chart generator: `python3 scripts/plot_findings.py` -> `charts/q3_shared_risk.svg` / `charts/q3_shared_risk.png`
- All 774 parsed dependencies: `data/shared_inventory.csv`
- Enriched 194 shared dependencies (`root_count >= 2`): `data/shared_weak_points.csv`
- Q2 root Scorecards vs. inherited shared risk: `data/root_q2_summary.csv`
- Direct API vs. GUAC `v1.1.0` comparison: `data/guac_comparison.csv`
- Live GUAC `main` vs. PR `#3363` recovered npm packages: `data/guac_pr3363_recovered.csv`
