#!/usr/bin/env python3
"""Parse Syft CycloneDX SBOMs and measure shared transitive dependencies."""

import csv
import glob
import json
import os
from collections import defaultdict
from urllib.parse import unquote

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SBOM_DIR = os.path.join(ROOT_DIR, "sboms")
OUT_CSV = os.path.join(ROOT_DIR, "data", "shared_inventory.csv")


def parse_purl(purl):
    """Extract (ecosystem, package_name, version) from a Syft PURL."""
    # Example: pkg:npm/%40fastify/error@4.3.0 or pkg:pypi/urllib3@2.2.3
    body = purl.split("pkg:", 1)[1]
    ecosystem, rest = body.split("/", 1)
    if "@" in rest:
        raw_name, version = rest.rsplit("@", 1)
    else:
        raw_name, version = rest, ""
    name = unquote(raw_name)
    if ecosystem == "pypi":
        name = name.lower().replace("_", "-")
    return ecosystem, name, version


def load_sboms():
    """Return dependency records grouped by (ecosystem, package_name)."""
    groups = defaultdict(lambda: {"roots": set(), "versions": set(), "purls": set()})
    totals_by_eco = defaultdict(set)

    for path in sorted(glob.glob(os.path.join(SBOM_DIR, "*.cdx.json"))):
        stem = os.path.basename(path).replace(".cdx.json", "")
        file_eco, root_pkg = stem.split("-", 1)

        with open(path, encoding="utf-8") as f:
            sbom = json.load(f)

        for comp in sbom.get("components", []):
            purl = comp.get("purl")
            if not purl or not purl.startswith("pkg:"):
                continue

            eco, name, version = parse_purl(purl)
            # Skip the root package itself and the temporary npm wrapper entry.
            if name in (root_pkg, f"sample-{root_pkg}"):
                continue

            totals_by_eco[file_eco].add(name)
            entry = groups[(eco, name)]
            entry["roots"].add(root_pkg)
            if version:
                entry["versions"].add(version)
            entry["purls"].add(purl)

    return groups, totals_by_eco


def main():
    groups, totals_by_eco = load_sboms()

    rows = []
    for (eco, name), info in groups.items():
        rows.append({
            "ecosystem": eco,
            "package": name,
            "root_count": len(info["roots"]),
            "roots": ";".join(sorted(info["roots"])),
            "version_count": len(info["versions"]),
            "versions": ";".join(sorted(info["versions"])),
            "purls": ";".join(sorted(info["purls"])),
        })

    rows.sort(key=lambda r: (r["ecosystem"], -r["root_count"], r["package"]))

    os.makedirs(os.path.dirname(OUT_CSV), exist_ok=True)
    with open(OUT_CSV, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["ecosystem", "package", "root_count", "roots", "version_count", "versions", "purls"],
        )
        writer.writeheader()
        writer.writerows(rows)

    for eco in sorted(totals_by_eco):
        eco_rows = [r for r in rows if r["ecosystem"] == eco]
        shared = [r for r in eco_rows if r["root_count"] >= 2]
        split = [r for r in shared if r["version_count"] >= 2]
        print(f"\n=== {eco}: {len(eco_rows)} unique deps, {len(shared)} shared (>=2 roots), {len(split)} with version splits ===")
        for r in shared:
            flag = " [VERSION SPLIT]" if r["version_count"] >= 2 else ""
            print(f"  {r['package']:28s} | roots={r['root_count']} ({r['roots']}) | versions={r['versions']}{flag}")

    print(f"\nWrote {len(rows)} rows to {OUT_CSV}")


if __name__ == "__main__":
    main()
