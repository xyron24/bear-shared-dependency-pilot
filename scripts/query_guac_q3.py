#!/usr/bin/env python3
"""Query a running local GUAC GraphQL server and compare Q3 results with direct API data."""

import csv
import json
import os
import sys
from collections import defaultdict
from urllib.request import Request, urlopen

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DIRECT_CSV = os.path.join(ROOT_DIR, "data", "shared_weak_points.csv")
OUT_CSV = os.path.join(ROOT_DIR, "data", "guac_comparison.csv")
GQL_URL = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8080/query"


def run_gql(query):
    req = Request(
        GQL_URL,
        data=json.dumps({"query": query}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    with urlopen(req, timeout=30) as resp:
        payload = json.loads(resp.read().decode("utf-8"))
    if payload.get("errors"):
        raise RuntimeError(f"GraphQL errors: {payload['errors']}")
    return payload["data"]


def norm_pkg(eco, ns, name):
    full = f"{ns}/{name}" if ns else name
    if eco == "pypi":
        return full.lower().replace("_", "-")
    if eco == "golang":
        return full.lower()
    return full


def main():
    sboms = run_gql("{ HasSBOM(hasSBOMSpec: {}) { uri } }")["HasSBOM"]
    deps = run_gql("{ IsDependency(isDependencySpec: {}) { id } }")["IsDependency"]

    hsa_rows = run_gql("""
    {
      HasSourceAt(hasSourceAtSpec: {}) {
        package { type namespaces { namespace names { name versions { version } } } }
        source { namespaces { namespace names { name } } }
      }
    }
    """)["HasSourceAt"]

    sc_rows = run_gql("""
    {
      scorecards(scorecardSpec: {}) {
        source { namespaces { namespace names { name } } }
        scorecard { aggregateScore timeScanned }
      }
    }
    """)["scorecards"]

    vuln_rows = run_gql("""
    {
      CertifyVuln(certifyVulnSpec: {}) {
        package { type namespaces { namespace names { name versions { version } } } }
        vulnerability { type vulnerabilityIDs { vulnerabilityID } }
      }
    }
    """)["CertifyVuln"]

    # Map (eco, pkg_name) -> set of source repos from GUAC HasSourceAt
    pkg_to_sources = defaultdict(set)
    for row in hsa_rows:
        pkg = row["package"]
        eco = pkg["type"]
        ns = pkg["namespaces"][0]["namespace"]
        nm = pkg["namespaces"][0]["names"][0]["name"]
        src_ns = row["source"]["namespaces"][0]["namespace"]
        src_nm = row["source"]["namespaces"][0]["names"][0]["name"]
        pkg_to_sources[(eco, norm_pkg(eco, ns, nm))].add(f"{src_ns}/{src_nm}".lower())

    # Map source repo -> (score, date) from GUAC scorecards
    src_to_sc = {}
    for row in sc_rows:
        src_ns = row["source"]["namespaces"][0]["namespace"]
        src_nm = row["source"]["namespaces"][0]["names"][0]["name"]
        key = f"{src_ns}/{src_nm}".lower()
        sc = row["scorecard"]
        src_to_sc[key] = (round(float(sc["aggregateScore"]), 1), (sc.get("timeScanned") or "")[:10])

    # Map (eco, pkg_name) -> set of "version:vuln_id" from GUAC CertifyVuln (osv only)
    pkg_to_vulns = defaultdict(set)
    for row in vuln_rows:
        if row["vulnerability"]["type"] != "osv":
            continue
        pkg = row["package"]
        eco = pkg["type"]
        ns = pkg["namespaces"][0]["namespace"]
        nm = pkg["namespaces"][0]["names"][0]["name"]
        ver = pkg["namespaces"][0]["names"][0]["versions"][0]["version"]
        for vid in row["vulnerability"]["vulnerabilityIDs"]:
            if vid.get("vulnerabilityID"):
                pkg_to_vulns[(eco, norm_pkg(eco, ns, nm))].add(f"{ver}:{vid['vulnerabilityID'].upper()}")

    with open(DIRECT_CSV, encoding="utf-8") as f:
        direct_rows = list(csv.DictReader(f))

    out_rows = []
    diffs = []
    for r in direct_rows:
        eco = r["ecosystem"]
        pkg = r["package"]
        lookup_pkg = pkg.lower() if eco == "golang" else pkg
        guac_sources = sorted(pkg_to_sources.get((eco, lookup_pkg), set()))
        guac_sc_score = ""
        guac_sc_date = ""
        for s in guac_sources:
            if s in src_to_sc:
                guac_sc_score, guac_sc_date = src_to_sc[s]
                break

        direct_sc = r["scorecard_score"] or r["scorecard_status"]
        guac_sc_label = str(guac_sc_score) if guac_sc_score != "" else ("no_scorecard" if guac_sources else "no_source")
        guac_osv = ";".join(sorted(pkg_to_vulns.get((eco, lookup_pkg), set())))

        out_row = {
            "ecosystem": eco,
            "package": pkg,
            "root_count": r["root_count"],
            "direct_repo": r["github_repo"],
            "guac_sources": ";".join(guac_sources),
            "direct_scorecard": direct_sc,
            "guac_scorecard": guac_sc_label,
            "guac_scorecard_date": guac_sc_date,
            "direct_osv": r["osv_by_version"],
            "guac_osv": guac_osv,
        }
        out_rows.append(out_row)

        if str(direct_sc) != str(guac_sc_label):
            diffs.append(out_row)

    with open(OUT_CSV, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(out_rows[0].keys()))
        writer.writeheader()
        writer.writerows(out_rows)

    print(
        f"GUAC totals: HasSBOM={len(sboms)} IsDependency={len(deps)} "
        f"HasSourceAt={len(hsa_rows)} scorecards={len(sc_rows)} CertifyVuln={len(vuln_rows)}"
    )
    print(f"\nComparison across {len(direct_rows)} shared packages ({len(diffs)} Scorecard differences between Direct API and GUAC deps.dev):")
    for d in diffs:
        print(
            f"  [{d['ecosystem']:4s}] {d['package']:24s} | direct={d['direct_scorecard']:8s} ({d['direct_repo']}) "
            f"| guac={d['guac_scorecard']:12s} ({d['guac_sources'] or 'none'}) date={d['guac_scorecard_date']}"
        )
    print(f"\nWrote {len(out_rows)} rows to {OUT_CSV}")


if __name__ == "__main__":
    main()
