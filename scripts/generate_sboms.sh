#!/usr/bin/env bash
set -euo pipefail

# Generates clean CycloneDX JSON SBOMs using Syft for 6 PyPI, 6 npm, and 6 Go projects.
# - PyPI: installs each package in an isolated venv and scans `pip freeze` output
#   so the virtual environment's bundled `pip` does not pollute the SBOM.
# - npm: generates a lockfile with `npm install --package-lock-only` and scans it.
# - Go: fetches each repository's go.mod via GitHub API and scans it directly.

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
SBOM_DIR="$ROOT_DIR/sboms"
TMP_DIR="$ROOT_DIR/.tmp-envs"

PYPI_PACKAGES=(requests flask fastapi boto3 pytest mkdocs)
NPM_PACKAGES=(express axios fastify eslint mocha yargs)
GO_REPOS=(
  "gin:gin-gonic/gin"
  "cobra:spf13/cobra"
  "gh-cli:cli/cli"
  "helm:helm/helm"
  "caddy:caddyserver/caddy"
  "prometheus:prometheus/prometheus"
)

mkdir -p "$SBOM_DIR" "$TMP_DIR"

echo "==> Generating PyPI SBOMs..."
for pkg in "${PYPI_PACKAGES[@]}"; do
  echo "  [pypi] $pkg"
  venv_dir="$TMP_DIR/pypi-$pkg-venv"
  req_dir="$TMP_DIR/pypi-$pkg-req"
  rm -rf "$venv_dir" "$req_dir"
  mkdir -p "$req_dir"

  python3 -m venv "$venv_dir"
  "$venv_dir/bin/pip" install --quiet --disable-pip-version-check "$pkg"
  "$venv_dir/bin/pip" freeze > "$req_dir/requirements.txt"

  syft "dir:$req_dir" -o "cyclonedx-json=$SBOM_DIR/pypi-$pkg.cdx.json" -q
done

echo "==> Generating npm SBOMs..."
for pkg in "${NPM_PACKAGES[@]}"; do
  echo "  [npm] $pkg"
  npm_dir="$TMP_DIR/npm-$pkg"
  rm -rf "$npm_dir"
  mkdir -p "$npm_dir"

  printf '{"name":"sample-%s","version":"1.0.0","private":true,"dependencies":{"%s":"latest"}}\n' "$pkg" "$pkg" > "$npm_dir/package.json"
  (cd "$npm_dir" && npm install --package-lock-only --silent --no-audit --no-fund)

  syft "file:$npm_dir/package-lock.json" -o "cyclonedx-json=$SBOM_DIR/npm-$pkg.cdx.json" -q
done

echo "==> Generating Go SBOMs..."
for entry in "${GO_REPOS[@]}"; do
  key="${entry%%:*}"
  repo="${entry#*:}"
  echo "  [golang] $key ($repo)"
  go_dir="$TMP_DIR/golang-$key"
  rm -rf "$go_dir"
  mkdir -p "$go_dir"

  gh api "repos/$repo/contents/go.mod" --jq '.content' | base64 -d > "$go_dir/go.mod"
  syft "file:$go_dir/go.mod" -o "cyclonedx-json=$SBOM_DIR/golang-$key.cdx.json" -q
done

rm -rf "$TMP_DIR"
echo "Done. Saved 18 SBOMs to $SBOM_DIR"
