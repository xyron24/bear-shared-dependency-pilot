#!/usr/bin/env bash
set -euo pipefail

# Runs a local in-memory GUAC v1.1.0 GraphQL server, ingests the 12 Syft SBOMs
# (down-versioned from CycloneDX 1.7 to 1.6 for guac v1.1.0 compatibility),
# runs OSV + deps.dev enrichment, and compares GUAC output against direct APIs.
#
# Expected binaries in .tmp-guac/ (download from github.com/guacsec/guac/releases/tag/v1.1.0):
#   - guacgql-darwin-amd64 (or guacgql)
#   - guacone-darwin-amd64 (or guacone)

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
GUAC_DIR="$ROOT_DIR/.tmp-guac"
SBOM_16_DIR="$GUAC_DIR/sboms-cdx16"
PORT="${GUAC_PORT:-18080}"

GUACGQL="${GUACGQL_BIN:-$GUAC_DIR/guacgql-darwin-amd64}"
GUACONE="${GUACONE_BIN:-$GUAC_DIR/guacone-darwin-amd64}"

if [[ ! -x "$GUACGQL" || ! -x "$GUACONE" ]]; then
  echo "Missing GUAC binaries. Download v1.1.0 guacgql and guacone into $GUAC_DIR first."
  exit 1
fi

mkdir -p "$SBOM_16_DIR"

# Syft v1.57.2 defaults to CycloneDX 1.7, which guac v1.1.0 (cyclonedx-go v0.9.2)
# rejects as DocumentUnknown. Convert specVersion to 1.6 in a temp directory.
python3 - "$ROOT_DIR/sboms" "$SBOM_16_DIR" << 'EOF'
import glob, json, os, sys
src, dst = sys.argv[1], sys.argv[2]
for p in sorted(glob.glob(os.path.join(src, "*.cdx.json"))):
    with open(p, encoding="utf-8") as f:
        doc = json.load(f)
    doc["specVersion"] = "1.6"
    doc["$schema"] = "http://cyclonedx.org/schema/bom-1.6.schema.json"
    with open(os.path.join(dst, os.path.basename(p)), "w", encoding="utf-8") as f:
        json.dump(doc, f)
EOF

"$GUACGQL" --gql-backend=keyvalue --kv-store=memmap --gql-listen-port="$PORT" > "$GUAC_DIR/guacgql.log" 2>&1 &
GQL_PID=$!
trap 'kill "$GQL_PID" 2>/dev/null || true' EXIT

for _ in $(seq 1 20); do
  if curl -s "http://localhost:$PORT/query" >/dev/null 2>&1; then
    break
  fi
  sleep 0.5
done

"$GUACONE" collect files \
  --gql-addr "http://localhost:$PORT/query" \
  --add-vuln-on-ingest \
  --add-depsdev-on-ingest \
  "$SBOM_16_DIR" > "$GUAC_DIR/ingest.log" 2>&1

python3 "$ROOT_DIR/scripts/query_guac_q3.py" "http://localhost:$PORT/query"
