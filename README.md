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

## Next steps

1. Enrich the shared dependencies with OSV advisories and OpenSSF Scorecard results.
2. Document findings and how the schema maps into GUAC (`PkgName` vs. `PkgVersion`).
