#!/usr/bin/env python3
"""Generate a classic two-panel notebook-style SVG chart for Q3 shared deps (Direct API vs GUAC v1.1.0)."""

import csv
import os
from html import escape

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DIRECT_CSV = os.path.join(ROOT_DIR, "data", "shared_weak_points.csv")
GUAC_CSV = os.path.join(ROOT_DIR, "data", "guac_comparison.csv")
OUT_SVG = os.path.join(ROOT_DIR, "charts", "q3_shared_risk.svg")

# Key shared deps showing fan-in, git:// drops, stale-cache drift, and direct 404 reversals.
PACKAGES = [
    ("npm", "debug", "debug*"),
    ("npm", "fast-deep-equal", "fast-deep-eq"),
    ("npm", "json-schema-traverse", "json-schema-tr"),
    ("npm", "has-symbols", "has-symbols"),
    ("npm", "ajv", "ajv"),
    ("npm", "minimatch", "minimatch+"),
    ("npm", "hasown", "hasown"),
    ("pypi", "python-dateutil", "py-dateutil"),
    ("pypi", "markupsafe", "markupsafe"),
    ("pypi", "click", "click"),
]


def to_float(val):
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

    # Compute Panel B totals directly from CSVs
    total_shared = len(direct)
    direct_scored = sum(1 for r in direct.values() if r["scorecard_status"] == "ok")
    guac_scored = sum(1 for r in guac.values() if to_float(r["guac_scorecard"]) is not None)
    guac_no_source = sum(1 for r in guac.values() if r["guac_scorecard"] == "no_source")
    guac_no_sc = sum(1 for r in guac.values() if r["guac_scorecard"] == "no_scorecard")

    W, H = 1040, 520

    # Panel A (Left): Vertical grouped bar chart
    ax1_x0, ax1_y0 = 64, 78
    ax1_w, ax1_h = 620, 290
    ax1_y1 = ax1_y0 + ax1_h

    # Panel B (Right): Coverage breakdown horizontal bars
    ax2_x0, ax2_y0 = 755, 118
    ax2_w, ax2_h = 250, 210

    def y_score(s):
        return ax1_y1 - (s / 10.0) * ax1_h

    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}">',
        "<defs>",
        '  <pattern id="hatch" width="6" height="6" patternTransform="rotate(45 0 0)" patternUnits="userSpaceOnUse">',
        '    <line x1="0" y1="0" x2="0" y2="6" stroke="#b91c1c" stroke-width="1.2" opacity="0.55"/>',
        "  </pattern>",
        "</defs>",
        "<style>",
        '  text { font-family: "DejaVu Sans", Arial, Helvetica, sans-serif; fill: #111111; }',
        "  .fig-title { font-size: 15px; font-weight: 700; }",
        "  .panel-title { font-size: 12.5px; font-weight: 700; fill: #222222; }",
        "  .tick { font-size: 10.5px; fill: #333333; }",
        "  .val { font-size: 9.5px; font-weight: 600; fill: #222222; paint-order: stroke; stroke: #ffffff; stroke-width: 2.5px; stroke-linejoin: round; }",
        "  .miss { font-size: 8.5px; font-weight: 700; fill: #991b1b; }",
        "  .foot { font-size: 10px; fill: #444444; }",
        "  .legend { font-size: 10.5px; fill: #222222; }",
        "</style>",
        f'<rect width="{W}" height="{H}" fill="#ffffff"/>',
        # Main figure title
        '<text x="24" y="30" class="fig-title">Shared Transitive Dependencies (12 Syft SBOMs): Direct Scorecard API vs. GUAC v1.1.0</text>',
        # Panel A title
        f'<text x="{ax1_x0}" y="62" class="panel-title">(a) Scorecard scores and missing/dropped repos across key shared deps</text>',
    ]

    # Panel A horizontal grid & Y ticks
    for t in range(0, 11, 2):
        ty = y_score(t)
        lines.append(f'<line x1="{ax1_x0}" y1="{ty:.1f}" x2="{ax1_x0 + ax1_w}" y2="{ty:.1f}" stroke="#e5e7eb" stroke-width="1"/>')
        lines.append(f'<line x1="{ax1_x0 - 4}" y1="{ty:.1f}" x2="{ax1_x0}" y2="{ty:.1f}" stroke="#222222" stroke-width="1"/>')
        lines.append(f'<text x="{ax1_x0 - 8}" y="{ty + 3.5:.1f}" text-anchor="end" class="tick">{t}</text>')

    # Y-axis label
    lines.append(
        f'<text x="20" y="{ax1_y0 + ax1_h / 2:.1f}" text-anchor="middle" class="tick" '
        f'transform="rotate(-90 20 {ax1_y0 + ax1_h / 2:.1f})">OpenSSF Scorecard (0-10)</text>'
    )

    # 5.0 reference dotted line
    y5 = y_score(5.0)
    lines.append(f'<line x1="{ax1_x0}" y1="{y5:.1f}" x2="{ax1_x0 + ax1_w}" y2="{y5:.1f}" stroke="#666666" stroke-width="1.2" stroke-dasharray="4,3"/>')
    lines.append(f'<text x="{ax1_x0 + 6}" y="{y5 - 5:.1f}" text-anchor="start" class="foot">cutoff = 5.0</text>')

    # Panel A bars
    n = len(PACKAGES)
    slot_w = ax1_w / n
    bar_w = 20

    for i, (eco, pkg, short_label) in enumerate(PACKAGES):
        cx = ax1_x0 + (i + 0.5) * slot_w
        d_sc = to_float(direct[(eco, pkg)]["scorecard_score"])
        g_sc = to_float(guac[(eco, pkg)]["guac_scorecard"])
        g_raw = guac[(eco, pkg)]["guac_scorecard"]

        # Direct API bar (left, muted teal)
        bx1 = cx - bar_w - 1.5
        if d_sc is not None:
            by = y_score(d_sc)
            bh = ax1_y1 - by
            lines.append(f'<rect x="{bx1:.1f}" y="{by:.1f}" width="{bar_w}" height="{bh:.1f}" fill="#2b6cb0" stroke="#1a365d" stroke-width="0.8"/>')
            lines.append(f'<text x="{bx1 + bar_w/2:.1f}" y="{by - 4:.1f}" text-anchor="middle" class="val">{d_sc:.1f}</text>')
        else:
            # 404 stub
            stub_h = 18
            lines.append(f'<rect x="{bx1:.1f}" y="{ax1_y1 - stub_h:.1f}" width="{bar_w}" height="{stub_h}" fill="url(#hatch)" stroke="#991b1b" stroke-width="0.9"/>')
            lines.append(f'<text x="{bx1 + bar_w/2:.1f}" y="{ax1_y1 - stub_h - 4:.1f}" text-anchor="middle" class="miss">404</text>')

        # GUAC bar (right, warm ochre)
        bx2 = cx + 1.5
        if g_sc is not None:
            by = y_score(g_sc)
            bh = ax1_y1 - by
            lines.append(f'<rect x="{bx2:.1f}" y="{by:.1f}" width="{bar_w}" height="{bh:.1f}" fill="#dd8428" stroke="#7c2d12" stroke-width="0.8"/>')
            lines.append(f'<text x="{bx2 + bar_w/2:.1f}" y="{by - 4:.1f}" text-anchor="middle" class="val">{g_sc:.1f}</text>')
        else:
            stub_h = 18
            lbl = "git://" if g_raw == "no_source" else "none"
            lines.append(f'<rect x="{bx2:.1f}" y="{ax1_y1 - stub_h:.1f}" width="{bar_w}" height="{stub_h}" fill="url(#hatch)" stroke="#991b1b" stroke-width="0.9"/>')
            lines.append(f'<text x="{bx2 + bar_w/2:.1f}" y="{ax1_y1 - stub_h - 4:.1f}" text-anchor="middle" class="miss">{lbl}</text>')

        # X tick and angled label
        lines.append(f'<line x1="{cx:.1f}" y1="{ax1_y1}" x2="{cx:.1f}" y2="{ax1_y1 + 4}" stroke="#222222" stroke-width="1"/>')
        lines.append(
            f'<text x="{cx + 2:.1f}" y="{ax1_y1 + 14}" text-anchor="end" class="tick" '
            f'transform="rotate(-32 {cx + 2:.1f} {ax1_y1 + 14})">{escape(short_label)}</text>'
        )

    # Panel A crisp black L-axes
    lines.append(f'<line x1="{ax1_x0}" y1="{ax1_y0}" x2="{ax1_x0}" y2="{ax1_y1}" stroke="#111111" stroke-width="1.2"/>')
    lines.append(f'<line x1="{ax1_x0}" y1="{ax1_y1}" x2="{ax1_x0 + ax1_w}" y2="{ax1_y1}" stroke="#111111" stroke-width="1.2"/>')

    # Panel A classic bordered legend box (top-left inside plot area)
    lx, ly = ax1_x0 + 10, ax1_y0 + 6
    lines.append(f'<rect x="{lx}" y="{ly}" width="252" height="62" fill="#ffffff" stroke="#888888" stroke-width="0.8"/>')
    lines.append(f'<rect x="{lx + 8}" y="{ly + 8}" width="12" height="10" fill="#2b6cb0" stroke="#1a365d" stroke-width="0.8"/>')
    lines.append(f'<text x="{lx + 26}" y="{ly + 17}" class="legend">Direct Scorecard API (Dec 2026)</text>')
    lines.append(f'<rect x="{lx + 8}" y="{ly + 25}" width="12" height="10" fill="#dd8428" stroke="#7c2d12" stroke-width="0.8"/>')
    lines.append(f'<text x="{lx + 26}" y="{ly + 34}" class="legend">GUAC v1.1.0 deps.dev (2026-08-24)</text>')
    lines.append(f'<rect x="{lx + 8}" y="{ly + 42}" width="12" height="10" fill="url(#hatch)" stroke="#991b1b" stroke-width="0.8"/>')
    lines.append(f'<text x="{lx + 26}" y="{ly + 51}" class="legend">Missing (404) or dropped (git:// #2866)</text>')

    # Panel B (Right): Summary of all 31 shared dependencies
    lines.append(f'<text x="{ax2_x0 - 25}" y="62" class="panel-title">(b) Coverage across all {total_shared} shared deps</text>')
    lines.append(f'<text x="{ax2_x0 - 25}" y="80" class="foot">12 SBOMs ingested -> 714 IsDependency edges</text>')

    summary_bars = [
        ("Direct API scored", direct_scored, "#2b6cb0", "#1a365d"),
        ("GUAC scored", guac_scored, "#dd8428", "#7c2d12"),
        ("GUAC no Scorecard", guac_no_sc, "#9ca3af", "#4b5563"),
        ("Dropped (git://)", guac_no_source, "#dc2626", "#7f1d1d"),
    ]
    row_step = 48
    for idx, (label, count, fill, stroke) in enumerate(summary_bars):
        ry = ax2_y0 + idx * row_step
        bw = (count / float(total_shared)) * ax2_w
        lines.append(f'<text x="{ax2_x0 - 25}" y="{ry - 5}" class="tick" style="font-weight:600">{escape(label)}</text>')
        lines.append(f'<rect x="{ax2_x0 - 25}" y="{ry}" width="{ax2_w}" height="20" fill="#f3f4f6" stroke="#d1d5db" stroke-width="0.8"/>')
        lines.append(f'<rect x="{ax2_x0 - 25}" y="{ry}" width="{bw:.1f}" height="20" fill="{fill}" stroke="{stroke}" stroke-width="0.8"/>')
        pct = round(100 * count / total_shared)
        lines.append(f'<text x="{ax2_x0 - 25 + bw + 6:.1f}" y="{ry + 14}" class="val">{count}/{total_shared} ({pct}%)</text>')

    # Extra key finding box under Panel B
    by_box = ax2_y0 + len(summary_bars) * row_step + 12
    lines.append(f'<rect x="{ax2_x0 - 25}" y="{by_box}" width="278" height="72" fill="#fafafa" stroke="#cccccc" stroke-width="0.9"/>')
    lines.append(f'<text x="{ax2_x0 - 16}" y="{by_box + 17}" class="val">Other live GUAC v1.1.0 checks:</text>')
    lines.append(f'<text x="{ax2_x0 - 16}" y="{by_box + 33}" class="foot">- Syft CDX 1.7 rejected (0/12); 1.6 = 12/12</text>')
    lines.append(f'<text x="{ax2_x0 - 16}" y="{by_box + 48}" class="foot">- 21 total npm repos dropped on git://</text>')
    lines.append(f'<text x="{ax2_x0 - 16}" y="{by_box + 63}" class="foot">- py-dateutil flips 6.6 -> 4.4 on Aug cache</text>')

    # Bottom footnotes
    lines.append('<text x="24" y="486" class="foot">* debug is pulled by 4 of 6 unrelated npm roots (axios, eslint, express, mocha) yet dropped by GUAC git:// parser (#2866).</text>')
    lines.append('<text x="24" y="502" class="foot">+ minimatch is version-split: mocha pulls 10.2.6 (2 active OSV GHSAs in GUAC), while eslint pulls 11.0.12 (0 OSV hits).</text>')

    lines.append("</svg>")

    os.makedirs(os.path.dirname(OUT_SVG), exist_ok=True)
    with open(OUT_SVG, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    print(f"Wrote {OUT_SVG}")


if __name__ == "__main__":
    main()
