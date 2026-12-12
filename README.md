# BEAR Inherited Risk - Shared Dependency Pilot

Small exploratory pilot looking at **Q3** of the OpenSSF BEAR inherited supply chain risk study: whether unrelated projects across PyPI and npm converge on the same shared transitive dependencies, and what their security posture looks like.

## Sample (12 projects)

- **PyPI (6):** `requests`, `flask`, `fastapi`, `boto3`, `pytest`, `mkdocs`
- **npm (6):** `express`, `axios`, `fastify`, `eslint`, `mocha`, `yargs`

## Usage

### 1. Generate Syft SBOMs

Requires `syft` (tested with `v1.57.2`), `python3`, and `npm`:

```bash
./scripts/generate_sboms.sh
```

Notes from generating the SBOMs:
- For **PyPI**, scanning a raw virtual environment caused Syft to include `pip` itself (and its bundled `.exe` launchers), which would make `pip` look like a shared dependency across every Python project. Scanning `pip freeze > requirements.txt` avoids that noise.
- For **npm**, each package is resolved with `npm install --package-lock-only` and scanned directly via `syft file:package-lock.json`.

### 2. Count shared transitive dependencies

```bash
python3 scripts/parse_shared.py
```

This parses the 12 CycloneDX SBOMs, normalizes PURLs (decoding `%40` scoped npm names and PEP 503 PyPI names), skips the root entries, and writes `data/shared_inventory.csv` with per-package root fan-in and version counts.

### 3. Enrich shared dependencies with OSV and Scorecard

```bash
python3 scripts/enrich_risk.py
```

This filters `data/shared_inventory.csv` to dependencies shared by 2 or more root projects, queries the OSV batch API per exact PURL, resolves each package to its GitHub repository via PyPI/npm metadata, fetches OpenSSF Scorecard results, and writes `data/shared_weak_points.csv`.

### 4. Run live GUAC v1.1.0 ingestion and compare with direct APIs

```bash
./scripts/run_guac_check.sh
```

Ingests the 12 SBOMs into a local in-memory GUAC `v1.1.0` server (`--add-vuln-on-ingest --add-depsdev-on-ingest`), queries the live GraphQL endpoint via `scripts/query_guac_q3.py`, and writes `data/guac_comparison.csv`. See [guac/README.md](guac/README.md) for the exact compatibility and data-drift findings.

## Findings and Data

![Direct Scorecard API vs GUAC v1.1.0 Scorecard Comparison](charts/q3_shared_risk.png)

- Summary report and GUAC graph mapping: [REPORT.md](REPORT.md)
- Live GUAC v1.1.0 ingestion notes and queries: [guac/README.md](guac/README.md), [guac/queries.graphql](guac/queries.graphql)
- Chart generator: `python3 scripts/plot_findings.py` -> `charts/q3_shared_risk.svg` / `charts/q3_shared_risk.png`
- All 256 parsed dependencies: `data/shared_inventory.csv`
- Enriched 31 shared dependencies (`root_count >= 2`): `data/shared_weak_points.csv`
- Direct API vs. GUAC `v1.1.0` comparison: `data/guac_comparison.csv`
