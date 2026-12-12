#!/usr/bin/env python3
"""Generate a clean SVG chart comparing Direct Scorecard API vs GUAC v1.1.0 for key Q3 shared deps."""

import csv
import os
from html import escape

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DIRECT_CSV = os.path.join(ROOT_DIR, "data", "shared_weak_points.csv")
GUAC_CSV = os.path.join(ROOT_DIR, "data", "guac_comparison.csv")
OUT_SVG = os.path.join(ROOT_DIR, "charts", "q3_shared_risk.svg")

# Focused subset highlighting high fan-in, low scores, version splits, OSV hits, and GUAC drift/drops.
SELECTED = [
    ("npm", "debug", "4/6 roots | dropped by GUAC (git://)"),
    ("npm", "ms", "4/6 roots"),
    ("npm", "fast-deep-equal", "lowest scored shared dep"),
    ("npm", "json-schema-traverse", "2 versions (0.4.1, 1.0.0)"),
    ("npm", "has-symbols", "dropped by GUAC (git://)"),
    ("npm", "ajv", "2 versions (6.15.0, 8.20.0)"),
    ("npm", "minimatch", "2 OSV on 10.2.6; 0 on 11.0.12"),
    ("npm", "hasown", "404 direct (hasOwn) -> 4.0 GUAC"),
    ("npm", "mime-db", "2 versions | -0.8 stale cache"),
    ("pypi", "python-dateutil", "2 versions | flips across 5.0"),
    ("pypi", "markupsafe", "-1.7 stale cache"),
    ("pypi", "click", "404 direct -> 7.4 GUAC"),
]


def parse_float(val):
    try:
        return float(val)
    except (TypeError, ValueError):
        return None


def main():
    direct = {}
    with open(DIRECT_CSV, encoding="utf-8") as f:
        for r in csv.DictReader(f):
            direct[(r["ecosystem"], r["package"])] = r

    guac = {}
    with open(GUAC_CSV, encoding="utf-8") as f:
        for r in csv.DictReader(f):
            guac[(r["ecosystem"], r["package"])] = r

    width = 1020
    margin_left = 185
    margin_right = 295
    plot_w = width - margin_left - margin_right
    top_y = 108
    row_h = 40
    bottom_pad = 64
    height = top_y + len(SELECTED) * row_h + bottom_pad

    def x_for(score):
        return margin_left + (score / 10.0) * plot_w

    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        '<style>',
        '  text { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif; }',
        '  .title { font-size: 18px; font-weight: 700; fill: #0f172a; }',
        '  .subtitle { font-size: 12px; fill: #475569; }',
        '  .pkg { font-size: 12.5px; font-weight: 600; fill: #1e293b; }',
        '  .eco { font-size: 10.5px; fill: #64748b; }',
        '  .note { font-size: 11px; fill: #334155; }',
        '  .note-alert { font-size: 11px; font-weight: 600; fill: #b91c1c; }',
        '  .axis { font-size: 11px; fill: #475569; }',
        '  .val { font-size: 10px; font-weight: 700; paint-order: stroke; stroke: #ffffff; stroke-width: 3px; stroke-linejoin: round; }',
        '</style>',
        f'<rect width="{width}" height="{height}" fill="#ffffff" rx="8"/>',
        f'<text x="24" y="34" class="title">Q3 Shared Dependencies: Direct Scorecard API vs. GUAC v1.1.0 (deps.dev)</text>',
        f'<text x="24" y="54" class="subtitle">12-project Syft SBOM pilot (6 PyPI, 6 npm) | Comparing Dec 2026 live Scorecard API against GUAC 2026-08-24 cache</text>',
        # Legend
        '<circle cx="30" cy="78" r="5.5" fill="#2563eb"/>',
        '<text x="42" y="82" class="axis">Direct Scorecard API (Dec 2026)</text>',
        '<polygon points="240,72 246,78 240,84 234,78" fill="#ea580c"/>',
        '<text x="252" y="82" class="axis">GUAC v1.1.0 deps.dev (2026-08-24)</text>',
        '<line x1="472" y1="78" x2="494" y2="78" stroke="#dc2626" stroke-width="1.5" stroke-dasharray="4,3"/>',
        '<text x="500" y="82" class="axis">Score = 5.0 reference cutoff</text>',
    ]

    # Alternating row backgrounds first so grid lines and 5.0 cutoff stay continuous
    chart_bottom = top_y + len(SELECTED) * row_h
    for idx in range(len(SELECTED)):
        if idx % 2 == 0:
            ry = top_y + idx * row_h
            lines.append(f'<rect x="16" y="{ry:.1f}" width="{width - 32}" height="{row_h}" fill="#f8fafc"/>')

    # Grid lines 0..10
    for tick in range(0, 11, 2):
        tx = x_for(tick)
        lines.append(f'<line x1="{tx:.1f}" y1="{top_y - 6}" x2="{tx:.1f}" y2="{chart_bottom}" stroke="#e2e8f0" stroke-width="1"/>')
        lines.append(f'<text x="{tx:.1f}" y="{chart_bottom + 18}" text-anchor="middle" class="axis">{tick}</text>')

    # 5.0 vertical threshold line
    x5 = x_for(5.0)
    lines.append(f'<line x1="{x5:.1f}" y1="{top_y - 6}" x2="{x5:.1f}" y2="{chart_bottom}" stroke="#dc2626" stroke-width="1.5" stroke-dasharray="5,4"/>')
    lines.append(f'<text x="{x5:.1f}" y="{chart_bottom + 18}" text-anchor="middle" class="axis" style="fill:#dc2626;font-weight:600">5.0</text>')
    lines.append(f'<text x="{margin_left + plot_w / 2:.1f}" y="{chart_bottom + 38}" text-anchor="middle" class="axis">OpenSSF Scorecard Aggregate Score (0 to 10)</text>')

    # Rows
    for idx, (eco, pkg, note) in enumerate(SELECTED):
        cy = top_y + idx * row_h + row_h / 2

        d_row = direct[(eco, pkg)]
        g_row = guac[(eco, pkg)]
        d_sc = parse_float(d_row["scorecard_score"])
        g_sc = parse_float(g_row["guac_scorecard"])

        # Left label
        lines.append(f'<text x="{margin_left - 14}" y="{cy - 1:.1f}" text-anchor="end" class="pkg">{escape(pkg)}</text>')
        lines.append(f'<text x="{margin_left - 14}" y="{cy + 12:.1f}" text-anchor="end" class="eco">{escape(eco)}</text>')

        # Connecting line if both scores exist
        if d_sc is not None and g_sc is not None:
            xd, xg = x_for(d_sc), x_for(g_sc)
            lines.append(f'<line x1="{xd:.1f}" y1="{cy:.1f}" x2="{xg:.1f}" y2="{cy:.1f}" stroke="#94a3b8" stroke-width="2"/>')

        # Direct API circle (blue)
        if d_sc is not None:
            xd = x_for(d_sc)
            lines.append(f'<circle cx="{xd:.1f}" cy="{cy:.1f}" r="6" fill="#2563eb"/>')
            offset = -12 if (g_sc is not None and d_sc >= g_sc) else 15
            if g_sc is None:
                offset = -11
            lines.append(f'<text x="{xd:.1f}" y="{cy + offset:.1f}" text-anchor="middle" class="val" fill="#1d4ed8">{d_sc:.1f}</text>')

        # GUAC diamond (orange)
        if g_sc is not None:
            xg = x_for(g_sc)
            pts = f"{xg:.1f},{cy-6.5:.1f} {xg+6.5:.1f},{cy:.1f} {xg:.1f},{cy+6.5:.1f} {xg-6.5:.1f},{cy:.1f}"
            lines.append(f'<polygon points="{pts}" fill="#ea580c"/>')
            offset = 16 if (d_sc is not None and d_sc >= g_sc) else -11
            if d_sc is None:
                offset = -11
            if d_sc is not None and abs(d_sc - g_sc) < 0.05:
                offset = 16
            lines.append(f'<text x="{xg:.1f}" y="{cy + offset:.1f}" text-anchor="middle" class="val" fill="#c2410c">{g_sc:.1f}</text>')

        # Right annotation
        is_alert = ("OSV" in note) or ("dropped" in note) or ("flips" in note)
        cls = "note-alert" if is_alert else "note"
        lines.append(f'<text x="{margin_left + plot_w + 16}" y="{cy + 4:.1f}" class="{cls}">{escape(note)}</text>')

    lines.append('</svg>')

    os.makedirs(os.path.dirname(OUT_SVG), exist_ok=True)
    with open(OUT_SVG, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    print(f"Wrote {OUT_SVG}")


if __name__ == "__main__":
    main()
