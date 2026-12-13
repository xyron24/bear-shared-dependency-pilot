#!/usr/bin/env python3
"""Check Q2 (hidden inherited risk): compare root project Scorecards against their shared deps."""

import csv
import json
import os
import urllib.error
import urllib.request
from urllib.parse import unquote

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SBOM_DIR = os.path.join(ROOT_DIR, "sboms")
SHARED_CSV = os.path.join(ROOT_DIR, "data", "shared_weak_points.csv")
OUT_CSV = os.path.join(ROOT_DIR, "data", "root_q2_summary.csv")

ROOT_REPOS = [
    ("golang", "gin", "gin-gonic/gin"),
    ("golang", "cobra", "spf13/cobra"),
    ("golang", "gh-cli", "cli/cli"),
    ("golang", "helm", "helm/helm"),
    ("golang", "caddy", "caddyserver/caddy"),
    ("golang", "prometheus", "prometheus/prometheus"),
    ("npm", "express", "expressjs/express"),
    ("npm", "axios", "axios/axios"),
    ("npm", "fastify", "fastify/fastify"),
    ("npm", "eslint", "eslint/eslint"),
    ("npm", "mocha", "mochajs/mocha"),
    ("npm", "yargs", "yargs/yargs"),
    ("pypi", "requests", "psf/requests"),
    ("pypi", "flask", "pallets/flask"),
    ("pypi", "fastapi", "fastapi/fastapi"),
    ("pypi", "boto3", "boto/boto3"),
    ("pypi", "pytest", "pytest-dev/pytest"),
    ("pypi", "mkdocs", "mkdocs/mkdocs"),
]


def fetch_scorecard(repo):
    url = f"https://api.securityscorecards.dev/projects/github.com/{repo}"
    req = urllib.request.Request(url, headers={"User-Agent": "bear-pilot-q2-check"})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            score = data.get("score")
            date = (data.get("date") or "")[:10]
            return score, date
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError):
        return None, ""


def parse_osv_by_version(raw):
    """Parse 'v0.22.0:GHSA-...,GO-...;v1.47.0:' into {version: [ids]}."""
    out = {}
    if not raw:
        return out
    for part in raw.split(";"):
        if ":" not in part:
            continue
        ver, ids = part.split(":", 1)
        id_list = [x.strip() for x in ids.split(",") if x.strip()]
        if id_list:
            out[ver.strip()] = id_list
    return out


def load_root_versions(eco, root):
    """Return {pkg_name: set(versions)} parsed from a root SBOM."""
    path = os.path.join(SBOM_DIR, f"{eco}-{root}.cdx.json")
    versions = {}
    with open(path, encoding="utf-8") as f:
        doc = json.load(f)
    for comp in doc.get("components", []):
        purl = comp.get("purl", "")
        if not purl.startswith("pkg:"):
            continue
        body = purl[4:].split("?", 1)[0].split("#", 1)[0]
        if "/" not in body or "@" not in body:
            continue
        ptype, rest = body.split("/", 1)
        if ptype != eco:
            continue
        name_part, ver = rest.rsplit("@", 1)
        name = unquote(name_part)
        if eco == "pypi":
            name = name.lower().replace("_", "-")
        versions.setdefault(name, set()).add(unquote(ver))
    return versions


def main():
    with open(SHARED_CSV, encoding="utf-8") as f:
        shared_rows = list(csv.DictReader(f))

    out_rows = []
    for eco, root, repo in ROOT_REPOS:
        root_score, root_date = fetch_scorecard(repo)
        root_vers = load_root_versions(eco, root)

        matched_shared = [
            r for r in shared_rows
            if r["ecosystem"] == eco and root in r["roots"].split(";")
        ]

        lt5 = []
        scored = []
        osv_hits = []
        for r in matched_shared:
            sc_raw = r.get("scorecard_score", "").strip()
            if sc_raw:
                sc_val = float(sc_raw)
                scored.append((sc_val, r["package"]))
                if sc_val < 5.0:
                    lt5.append((sc_val, r["package"]))
            vulns_by_ver = parse_osv_by_version(r.get("osv_by_version", ""))
            if vulns_by_ver:
                pulled = root_vers.get(r["package"], set())
                hit_vers = [v for v in sorted(pulled) if v in vulns_by_ver]
                if hit_vers:
                    osv_hits.append(f"{r['package']}@{','.join(hit_vers)}")

        scored.sort(key=lambda x: x[0])
        min_sc = f"{scored[0][0]:.1f}" if scored else ""
        min_pkg = scored[0][1] if scored else ""

        out_rows.append({
            "ecosystem": eco,
            "root": root,
            "github_repo": repo,
            "root_scorecard": f"{root_score:.1f}" if root_score is not None else "",
            "root_scorecard_date": root_date,
            "shared_deps_total": len(matched_shared),
            "shared_deps_lt5": len(lt5),
            "min_shared_scorecard": min_sc,
            "min_shared_pkg": min_pkg,
            "osv_affected_shared_deps": len(osv_hits),
            "osv_affected_pkgs": ";".join(osv_hits),
        })

    fields = list(out_rows[0].keys())
    with open(OUT_CSV, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(out_rows)

    print(f"Wrote {len(out_rows)} rows to {OUT_CSV}\n")
    for r in out_rows:
        print(
            f"{r['ecosystem']:6s} {r['root']:11s} score={r['root_scorecard'] or 'NA':>4s} "
            f"shared={r['shared_deps_total']:3d} lt5={r['shared_deps_lt5']:2d} "
            f"min={r['min_shared_scorecard'] or 'NA':>4s} ({r['min_shared_pkg']}) "
            f"osv={r['osv_affected_shared_deps']} {r['osv_affected_pkgs']}"
        )

    scored_roots = [r for r in out_rows if r["root_scorecard"]]
    ge7 = [r for r in scored_roots if float(r["root_scorecard"]) >= 7.0]
    ge7_weak = [r for r in ge7 if r["shared_deps_lt5"] > 0 or r["osv_affected_shared_deps"] > 0]
    ge6 = [r for r in scored_roots if float(r["root_scorecard"]) >= 6.0]
    ge6_weak = [r for r in ge6 if r["shared_deps_lt5"] > 0 or r["osv_affected_shared_deps"] > 0]
    print(f"\nSummary: scored roots={len(scored_roots)}/18")
    print(f"  Roots >= 7.0: {len(ge7)} | inheriting <5.0 or OSV shared dep: {len(ge7_weak)}")
    print(f"  Roots >= 6.0: {len(ge6)} | inheriting <5.0 or OSV shared dep: {len(ge6_weak)}")


if __name__ == "__main__":
    main()
