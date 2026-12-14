#!/usr/bin/env python3
"""Run an apples-to-apples GUAC ingestion comparison: main (b4de1c8) vs PR #3363 (2e5ac7f)."""

import csv
import json
import os
import re
import subprocess
import sys
import time
from collections import defaultdict
from urllib.error import URLError
from urllib.request import Request, urlopen

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TMP_DIR = os.path.join(ROOT_DIR, ".tmp-guac")
SBOM_DIR = os.path.join(ROOT_DIR, "sboms")
SHARED_CSV = os.path.join(ROOT_DIR, "data", "shared_weak_points.csv")
ROOT_Q2_CSV = os.path.join(ROOT_DIR, "data", "root_q2_summary.csv")
OUT_CSV = os.path.join(ROOT_DIR, "data", "guac_pr3363_recovered.csv")


def run_gql(url, query):
    req = Request(
        url,
        data=json.dumps({"query": query}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    with urlopen(req, timeout=30) as resp:
        payload = json.loads(resp.read().decode("utf-8"))
    if payload.get("errors"):
        raise RuntimeError(f"GraphQL errors: {payload['errors']}")
    return payload["data"]


def wait_for_server(url, timeout_s=20):
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            run_gql(url, "{ __typename }")
            return
        except (URLError, OSError, RuntimeError):
            time.sleep(0.5)
    raise RuntimeError(f"Timed out waiting for guacgql at {url}")


def norm_pkg(eco, ns, name):
    full = f"{ns}/{name}" if ns else name
    if eco == "pypi":
        return full.lower().replace("_", "-")
    if eco == "golang":
        return full.lower()
    return full


def run_single(label, guacgql_bin, guacone_bin, port):
    gql_url = f"http://localhost:{port}/query"
    gql_log_path = os.path.join(TMP_DIR, f"guacgql-{label}.log")
    ingest_log_path = os.path.join(TMP_DIR, f"ingest-{label}.log")

    gql_log = open(gql_log_path, "w", encoding="utf-8")
    proc = subprocess.Popen(
        [
            guacgql_bin,
            "--gql-backend=keyvalue",
            "--kv-store=memmap",
            f"--gql-listen-port={port}",
        ],
        stdout=gql_log,
        stderr=subprocess.STDOUT,
    )
    try:
        wait_for_server(gql_url)
        with open(ingest_log_path, "w", encoding="utf-8") as ilog:
            res = subprocess.run(
                [
                    guacone_bin,
                    "collect",
                    "files",
                    "--gql-addr",
                    gql_url,
                    "--add-vuln-on-ingest",
                    "--add-depsdev-on-ingest",
                    SBOM_DIR,
                ],
                stdout=ilog,
                stderr=subprocess.STDOUT,
                check=False,
            )
        if res.returncode != 0:
            raise RuntimeError(f"guacone ({label}) failed with exit code {res.returncode}; check {ingest_log_path}")

        sboms = run_gql(gql_url, "{ HasSBOM(hasSBOMSpec: {}) { uri } }")["HasSBOM"]
        deps = run_gql(gql_url, "{ IsDependency(isDependencySpec: {}) { id } }")["IsDependency"]
        hsa_rows = run_gql(
            gql_url,
            """
            {
              HasSourceAt(hasSourceAtSpec: {}) {
                package { type namespaces { namespace names { name } } }
                source { namespaces { namespace names { name } } }
              }
            }
            """,
        )["HasSourceAt"]
        sc_rows = run_gql(
            gql_url,
            """
            {
              scorecards(scorecardSpec: {}) {
                source { namespaces { namespace names { name } } }
                scorecard { aggregateScore timeScanned }
              }
            }
            """,
        )["scorecards"]
        vuln_rows = run_gql(gql_url, "{ CertifyVuln(certifyVulnSpec: {}) { id } }")["CertifyVuln"]
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        gql_log.close()

    with open(ingest_log_path, encoding="utf-8", errors="replace") as f:
        log_text = f.read()
    git_errs = re.findall(r"unable to parse source url:\s*(git://[^\s,]+)", log_text, flags=re.IGNORECASE)

    pkg_to_sources = defaultdict(set)
    for row in hsa_rows:
        pkg = row["package"]
        eco = pkg["type"]
        ns = pkg["namespaces"][0]["namespace"]
        nm = pkg["namespaces"][0]["names"][0]["name"]
        src_ns = row["source"]["namespaces"][0]["namespace"]
        src_nm = row["source"]["namespaces"][0]["names"][0]["name"]
        pkg_to_sources[(eco, norm_pkg(eco, ns, nm))].add(f"{src_ns}/{src_nm}".lower())

    src_to_sc = {}
    for row in sc_rows:
        src_ns = row["source"]["namespaces"][0]["namespace"]
        src_nm = row["source"]["namespaces"][0]["names"][0]["name"]
        key = f"{src_ns}/{src_nm}".lower()
        sc = row["scorecard"]
        src_to_sc[key] = (round(float(sc["aggregateScore"]), 1), (sc.get("timeScanned") or "")[:10])

    return {
        "label": label,
        "totals": {
            "HasSBOM": len(sboms),
            "IsDependency": len(deps),
            "HasSourceAt": len(hsa_rows),
            "CertifyScorecard": len(sc_rows),
            "CertifyVuln": len(vuln_rows),
            "git_parse_error_lines": len(git_errs),
            "git_parse_error_unique_urls": len(set(u.lower() for u in git_errs)),
        },
        "pkg_to_sources": pkg_to_sources,
        "src_to_sc": src_to_sc,
    }


def main():
    guacgql_bin = sys.argv[1] if len(sys.argv) > 1 else os.path.join(TMP_DIR, "guacgql-pr3363")
    guacone_before = sys.argv[2] if len(sys.argv) > 2 else os.path.join(TMP_DIR, "guacone-main")
    guacone_after = sys.argv[3] if len(sys.argv) > 3 else os.path.join(TMP_DIR, "guacone-pr3363")

    for path in (guacgql_bin, guacone_before, guacone_after):
        if not os.path.isfile(path):
            raise FileNotFoundError(f"Missing binary: {path}")

    print("Running baseline ingestion (guac main b4de1c8) on 18 CycloneDX 1.7 SBOMs...")
    before = run_single("main", guacgql_bin, guacone_before, port=18081)
    print("Running patched ingestion (guac PR #3363 / 2e5ac7f) on 18 CycloneDX 1.7 SBOMs...")
    after = run_single("pr3363", guacgql_bin, guacone_after, port=18082)

    print("\n=== GRAPH TOTALS (BEFORE vs AFTER PR #3363) ===")
    for k in (
        "HasSBOM",
        "IsDependency",
        "HasSourceAt",
        "CertifyScorecard",
        "CertifyVuln",
        "git_parse_error_lines",
        "git_parse_error_unique_urls",
    ):
        b, a = before["totals"][k], after["totals"][k]
        diff = a - b
        sign = "+" if diff > 0 else ""
        print(f"  {k:28s}: before={b:5d}  after={a:5d}  delta={sign}{diff}")

    with open(SHARED_CSV, encoding="utf-8") as f:
        shared_map = {}
        shared_rows = list(csv.DictReader(f))
        for r in shared_rows:
            key = (r["ecosystem"], r["package"].lower() if r["ecosystem"] == "golang" else r["package"])
            shared_map[key] = r

    all_keys = sorted(set(before["pkg_to_sources"].keys()) | set(after["pkg_to_sources"].keys()))
    recovered = []
    for key in all_keys:
        b_srcs = before["pkg_to_sources"].get(key, set())
        a_srcs = after["pkg_to_sources"].get(key, set())
        new_srcs = sorted(a_srcs - b_srcs)
        if not new_srcs:
            continue
        sc_score, sc_date = "", ""
        for s in new_srcs:
            if s in after["src_to_sc"]:
                sc_score, sc_date = after["src_to_sc"][s]
                break
        shared_info = shared_map.get(key)
        recovered.append(
            {
                "ecosystem": key[0],
                "package": key[1],
                "shared_root_count": shared_info["root_count"] if shared_info else "1",
                "shared_roots": shared_info["roots"] if shared_info else "",
                "guac_source_after": ";".join(new_srcs),
                "guac_scorecard_after": sc_score,
                "guac_scorecard_date": sc_date,
            }
        )

    with open(OUT_CSV, "w", newline="", encoding="utf-8") as f:
        fieldnames = [
            "ecosystem",
            "package",
            "shared_root_count",
            "shared_roots",
            "guac_source_after",
            "guac_scorecard_after",
            "guac_scorecard_date",
        ]
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(recovered)

    recovered_repos = sorted({r["guac_source_after"] for r in recovered})
    recovered_with_sc = [r for r in recovered if r["guac_scorecard_after"] != ""]
    recovered_shared = [r for r in recovered if int(r["shared_root_count"]) >= 2]
    print(
        f"\nRecovered packages: {len(recovered)} (unique repos: {len(recovered_repos)}, "
        f"with Scorecard: {len(recovered_with_sc)}, shared across >=2 roots: {len(recovered_shared)})"
    )
    for r in recovered:
        tag = f"SHARED({r['shared_root_count']}: {r['shared_roots']})" if int(r["shared_root_count"]) >= 2 else "single-root"
        print(
            f"  [{r['ecosystem']}] {r['package']:30s} -> {r['guac_source_after']:42s} "
            f"score={str(r['guac_scorecard_after'] or 'none'):5s}  {tag}"
        )

    print("\n=== Q2 SHARED-DEP SCORECARD IMPACT ON NPM ROOTS (GUAC-ONLY) ===")
    with open(ROOT_Q2_CSV, encoding="utf-8") as f:
        q2_roots = [r for r in csv.DictReader(f) if r["ecosystem"] == "npm"]

    for rr in q2_roots:
        root = rr["root"]
        matched = [r for r in shared_rows if r["ecosystem"] == "npm" and root in r["roots"].split(";")]

        def eval_run(run_data):
            scored = []
            lt5 = []
            for r in matched:
                srcs = run_data["pkg_to_sources"].get(("npm", r["package"]), set())
                sc = None
                for s in sorted(srcs):
                    if s in run_data["src_to_sc"]:
                        sc = run_data["src_to_sc"][s][0]
                        break
                if sc is not None:
                    scored.append((sc, r["package"]))
                    if sc < 5.0:
                        lt5.append((sc, r["package"]))
            scored.sort()
            min_s = f"{scored[0][0]} ({scored[0][1]})" if scored else "none"
            return len(scored), len(lt5), min_s

        b_sc, b_lt5, b_min = eval_run(before)
        a_sc, a_lt5, a_min = eval_run(after)
        print(
            f"  npm/{root:8s} (root={rr['root_scorecard']}): "
            f"scored {b_sc}->{a_sc}, <5.0 {b_lt5}->{a_lt5}, min: {b_min} -> {a_min}"
        )

    print(f"\nWrote {len(recovered)} rows to {OUT_CSV}")


if __name__ == "__main__":
    main()
