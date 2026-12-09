# BEAR Inherited Risk — Shared Dependency Pilot

Small exploratory pilot looking at **Q3** of the OpenSSF BEAR inherited supply chain risk study: whether unrelated projects across PyPI and npm converge on the same shared transitive dependencies, and what their security posture looks like.

## Sample (12 projects)

- **PyPI (6):** `requests`, `flask`, `fastapi`, `boto3`, `pytest`, `mkdocs`
- **npm (6):** `express`, `axios`, `fastify`, `eslint`, `mocha`, `yargs`

## Generating the SBOMs

Requires `syft` (tested with `v1.57.2`), `python3`, and `npm`:

```bash
./scripts/generate_sboms.sh
```

Notes from generating the SBOMs:
- For **PyPI**, scanning a raw virtual environment caused Syft to include `pip` itself (and its bundled `.exe` launchers), which would make `pip` look like a shared dependency across every Python project. Scanning `pip freeze > requirements.txt` avoids that noise.
- For **npm**, each package is resolved with `npm install --package-lock-only` and scanned directly via `syft file:package-lock.json`.

## Next steps

1. Parse the 12 CycloneDX SBOMs to count shared transitive packages and version splits (`PkgName` vs. `PkgVersion`).
2. Enrich shared dependencies with OSV advisories and OpenSSF Scorecard results.
3. Document findings and how the schema maps into GUAC.
