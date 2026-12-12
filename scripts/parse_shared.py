#!/usr/bin/env python3
"""Parse Syft CycloneDX SBOMs across PyPI, npm, and Go for shared deps and depth splits."""

import csv
import glob
import json
import os
from collections import defaultdict
from urllib.parse import unquote

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SBOM_DIR = os.path.join(ROOT_DIR, "sboms")
DIRECT_JSON = os.path.join(ROOT_DIR, "data", "direct_deps.json")
OUT_CSV = os.path.join(ROOT_DIR, "data", "shared_inventory.csv")


def parse_purl(purl):
    """Extract (ecosystem, package_name, version) from a Syft PURL."""
    # Example: pkg:npm/%40fastify/error@4.3.0 or pkg:golang/golang.org/x/sys@v0.30.0
    body = purl.split("pkg:", 1)[1]
    ecosystem, rest = body.split("/", 1)
    if "?" in rest:
        rest = rest.split("?", 1)[0]
    if "@" in rest:
        raw_name, version = rest.rsplit("@", 1)
    else:
        raw_name, version = rest, ""
    name = unquote(raw_name)
    if ecosystem == "pypi":
        name = name.lower().replace("_", "-")
    return ecosystem, name, version


def load_direct_map():
    if not os.path.exists(DIRECT_JSON):
        return {}
    with open(DIRECT_JSON, encoding="utf-8") as f:
        raw = json.load(f)
    return {
        eco: {root: set(deps) for root, deps in roots.items()}
        for eco, roots in raw.items()
    }


def load_sboms(direct_map):
    """Return dependency records grouped by (ecosystem, package_name) with depth roles."""
    groups = defaultdict(
        lambda: {
            "roots": set(),
            "direct_roots": set(),
            "transitive_roots": set(),
            "versions": set(),
            "purls": set(),
        }
    )
    totals_by_eco = defaultdict(set)

    for path in sorted(glob.glob(os.path.join(SBOM_DIR, "*.cdx.json"))):
        stem = os.path.basename(path).replace(".cdx.json", "")
        file_eco, root_pkg = stem.split("-", 1)
        root_directs = direct_map.get(file_eco, {}).get(root_pkg, set())

        with open(path, encoding="utf-8") as f:
            sbom = json.load(f)

        for comp in sbom.get("components", []):
            purl = comp.get("purl")
            if not purl or not purl.startswith("pkg:"):
                continue

            eco, name, version = parse_purl(purl)
            # Skip root package and temporary npm wrapper entries.
            if name in (root_pkg, f"sample-{root_pkg}"):
                continue

            totals_by_eco[file_eco].add(name)
            entry = groups[(eco, name)]
            entry["roots"].add(root_pkg)
            if name in root_directs:
                entry["direct_roots"].add(root_pkg)
            else:
                entry["transitive_roots"].add(root_pkg)
            if version:
                entry["versions"].add(version)
            entry["purls"].add(purl)

    return groups, totals_by_eco


def depth_role(direct_cnt, transitive_cnt):
    if direct_cnt > 0 and transitive_cnt == 0:
        return "direct_only"
    if direct_cnt == 0 and transitive_cnt > 0:
        return "transitive_only"
    return "mixed"


def main():
    direct_map = load_direct_map()
    groups, totals_by_eco = load_sboms(direct_map)

    rows = []
    for (eco, name), info in groups.items():
        d_cnt = len(info["direct_roots"])
        t_cnt = len(info["transitive_roots"])
        rows.append({
            "ecosystem": eco,
            "package": name,
            "root_count": len(info["roots"]),
            "direct_roots": d_cnt,
            "transitive_roots": t_cnt,
            "depth_role": depth_role(d_cnt, t_cnt),
            "roots": ";".join(sorted(info["roots"])),
            "version_count": len(info["versions"]),
            "versions": ";".join(sorted(info["versions"])),
            "purls": ";".join(sorted(info["purls"])),
        })

    rows.sort(key=lambda r: (r["ecosystem"], -r["root_count"], r["package"]))

    os.makedirs(os.path.dirname(OUT_CSV), exist_ok=True)
    fieldnames = [
        "ecosystem", "package", "root_count", "direct_roots", "transitive_roots",
        "depth_role", "roots", "version_count", "versions", "purls",
    ]
    with open(OUT_CSV, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    for eco in sorted(totals_by_eco):
        eco_rows = [r for r in rows if r["ecosystem"] == eco]
        shared = [r for r in eco_rows if r["root_count"] >= 2]
        split = [r for r in shared if r["version_count"] >= 2]
        trans_only = [r for r in shared if r["depth_role"] == "transitive_only"]
        mixed = [r for r in shared if r["depth_role"] == "mixed"]
        direct_only = [r for r in shared if r["depth_role"] == "direct_only"]
        print(
            f"\n=== {eco}: {len(eco_rows)} unique deps, {len(shared)} shared (>=2 roots), "
            f"{len(split)} version splits | depth: direct_only={len(direct_only)}, mixed={len(mixed)}, transitive_only={len(trans_only)} ==="
        )
        for r in shared[:15]:
            flag = " [SPLIT]" if r["version_count"] >= 2 else ""
            print(
                f"  {r['package']:40s} | roots={r['root_count']} (d={r['direct_roots']}, t={r['transitive_roots']}) "
                f"| v={r['version_count']}{flag}"
            )

    print(f"\nWrote {len(rows)} rows to {OUT_CSV}")


if __name__ == "__main__":
    main()
