#!/usr/bin/env python3
"""Enrich shared dependencies across PyPI, npm, and Go with OSV advisories and Scorecard data."""

import csv
import json
import os
import re
import time
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
IN_CSV = os.path.join(ROOT_DIR, "data", "shared_inventory.csv")
OUT_CSV = os.path.join(ROOT_DIR, "data", "shared_weak_points.csv")

GITHUB_RE = re.compile(r"github\.com[:/]([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)")
USER_AGENT = "bear-shared-dependency-pilot/0.2"


def fetch_json(url, payload=None):
    """Fetch JSON via GET or POST. Returns (status_code, data_or_none)."""
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    body = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(payload).encode("utf-8")

    req = Request(url, data=body, headers=headers)
    try:
        with urlopen(req, timeout=15) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except HTTPError as err:
        return err.code, None
    except (URLError, TimeoutError, json.JSONDecodeError):
        return 0, None


def extract_github_repo(urls):
    """Find the first github.com owner/repo pair in a list of candidate URLs."""
    for raw in urls:
        if not raw or not isinstance(raw, str):
            continue
        match = GITHUB_RE.search(raw)
        if match:
            owner, repo = match.group(1), match.group(2)
            repo = repo.removesuffix(".git").rstrip("/")
            if owner.lower() not in ("sponsors", "orgs"):
                return f"{owner}/{repo}"
    return None


def resolve_github_repo(ecosystem, package, sample_version=""):
    """Resolve a package name to its upstream GitHub repo (HasSourceAt)."""
    urls = []
    if ecosystem == "pypi":
        status, data = fetch_json(f"https://pypi.org/pypi/{quote(package)}/json")
        if status != 200 or not data:
            return None, f"registry_http_{status}"
        info = data.get("info", {})
        project_urls = info.get("project_urls") or {}
        for key in sorted(project_urls, key=lambda k: 0 if any(w in k.lower() for w in ("source", "repo", "code", "github")) else 1):
            urls.append(project_urls[key])
        urls.append(info.get("home_page"))
    elif ecosystem == "npm":
        status, data = fetch_json(f"https://registry.npmjs.org/{quote(package, safe='@/')}")
        if status != 200 or not data:
            return None, f"registry_http_{status}"
        repo_field = data.get("repository")
        if isinstance(repo_field, dict):
            urls.append(repo_field.get("url"))
        elif isinstance(repo_field, str):
            urls.append(repo_field)
        urls.append(data.get("homepage"))
        bugs_field = data.get("bugs")
        if isinstance(bugs_field, dict):
            urls.append(bugs_field.get("url"))
    elif ecosystem == "golang":
        # Direct github.com/owner/repo(/subpath) module paths need no network lookup.
        direct = extract_github_repo([package])
        if direct:
            return direct, "resolved"
        if sample_version:
            url = f"https://api.deps.dev/v3/systems/go/packages/{quote(package, safe='')}/versions/{quote(sample_version, safe='')}"
            status, data = fetch_json(url)
            if status == 200 and data:
                for link in data.get("links") or []:
                    if link.get("label") == "SOURCE_REPO":
                        urls.append(link.get("url"))
                for rp in data.get("relatedProjects") or []:
                    pid = (rp.get("projectKey") or {}).get("id", "")
                    if pid:
                        urls.append(pid)
                for link in data.get("links") or []:
                    urls.append(link.get("url"))
            else:
                return None, f"depsdev_http_{status}"
    else:
        return None, "unsupported_ecosystem"

    repo = extract_github_repo(urls)
    if repo:
        return repo, "resolved"
    if any(u for u in urls if isinstance(u, str) and u.strip()):
        return None, "non_github"
    return None, "missing_repo_url"


def query_osv_batch(purls):
    """Query OSV batch API in chunks of 100 PURLs. Returns {purl: [vuln_ids]}."""
    out = {}
    for i in range(0, len(purls), 100):
        chunk = purls[i : i + 100]
        payload = {"queries": [{"package": {"purl": p}} for p in chunk]}
        status, data = fetch_json("https://api.osv.dev/v1/querybatch", payload=payload)
        if status != 200 or not data:
            for p in chunk:
                out[p] = []
            continue
        for purl, result in zip(chunk, data.get("results", [])):
            out[purl] = [v.get("id", "") for v in result.get("vulns", []) if v.get("id")]
    return out


def fetch_scorecard(github_repo):
    """Fetch OpenSSF Scorecard metrics for a github.com/owner/repo."""
    url = f"https://api.securityscorecards.dev/projects/github.com/{github_repo}"
    status, data = fetch_json(url)
    if status != 200 or not data:
        return {"scorecard_status": f"http_{status}"}

    checks = {c["name"]: c["score"] for c in data.get("checks", []) if "name" in c}
    low_checks = sorted(name for name, score in checks.items() if 0 <= score <= 3)

    return {
        "scorecard_status": "ok",
        "scorecard_score": data.get("score", ""),
        "scorecard_date": (data.get("date") or "")[:10],
        "maintained": checks.get("Maintained", ""),
        "code_review": checks.get("Code-Review", ""),
        "branch_protection": checks.get("Branch-Protection", ""),
        "pinned_deps": checks.get("Pinned-Dependencies", ""),
        "low_checks": ";".join(low_checks),
    }


def main():
    with open(IN_CSV, encoding="utf-8") as f:
        shared_rows = [r for r in csv.DictReader(f) if int(r["root_count"]) >= 2]

    all_purls = []
    for row in shared_rows:
        all_purls.extend(p for p in row["purls"].split(";") if p)

    print(f"Querying OSV batch API for {len(all_purls)} PURLs across {len(shared_rows)} shared packages...")
    osv_map = query_osv_batch(all_purls)

    scorecard_cache = {}
    enriched = []

    for idx, row in enumerate(shared_rows, 1):
        eco = row["ecosystem"]
        pkg = row["package"]
        purls = [p for p in row["purls"].split(";") if p]
        versions = [v for v in row["versions"].split(";") if v]

        vuln_ids = sorted({vid for p in purls for vid in osv_map.get(p, [])})
        osv_by_version = []
        for p in purls:
            vids = osv_map.get(p, [])
            if vids:
                ver = p.rsplit("@", 1)[1] if "@" in p else p
                osv_by_version.append(f"{ver}:{','.join(sorted(vids))}")

        repo, source_status = resolve_github_repo(eco, pkg, versions[0] if versions else "")
        if repo:
            if repo not in scorecard_cache:
                scorecard_cache[repo] = fetch_scorecard(repo)
                time.sleep(0.05)
            sc = scorecard_cache[repo]
        else:
            sc = {"scorecard_status": "no_github_repo"}

        out_row = {
            "ecosystem": eco,
            "package": pkg,
            "root_count": row["root_count"],
            "direct_roots": row["direct_roots"],
            "transitive_roots": row["transitive_roots"],
            "depth_role": row["depth_role"],
            "roots": row["roots"],
            "version_count": row["version_count"],
            "versions": row["versions"],
            "osv_vuln_count": len(vuln_ids),
            "osv_vuln_ids": ";".join(vuln_ids),
            "osv_by_version": ";".join(osv_by_version),
            "source_status": source_status,
            "github_repo": repo or "",
            "scorecard_status": sc.get("scorecard_status", ""),
            "scorecard_score": sc.get("scorecard_score", ""),
            "scorecard_date": sc.get("scorecard_date", ""),
            "maintained": sc.get("maintained", ""),
            "code_review": sc.get("code_review", ""),
            "branch_protection": sc.get("branch_protection", ""),
            "pinned_deps": sc.get("pinned_deps", ""),
            "low_checks": sc.get("low_checks", ""),
        }
        enriched.append(out_row)
        if idx % 30 == 0 or idx == len(shared_rows):
            print(f"  processed {idx}/{len(shared_rows)} shared packages (unique repos queried: {len(scorecard_cache)})")

    fieldnames = list(enriched[0].keys())
    with open(OUT_CSV, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(enriched)

    print(f"\nWrote {len(enriched)} enriched rows to {OUT_CSV}")


if __name__ == "__main__":
    main()
