#!/usr/bin/env python3
"""Generate a two-panel notebook-style SVG chart across PyPI, npm, and Go (18 Syft SBOMs)."""

import csv
import os
from html import escape

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DIRECT_CSV = os.path.join(ROOT_DIR, "data", "shared_weak_points.csv")
GUAC_CSV = os.path.join(ROOT_DIR, "data", "guac_comparison.csv")
OUT_SVG = os.path.join(ROOT_DIR, "charts", "q3_shared_risk.svg")

# Key shared deps across Go, npm, and PyPI illustrating high fan-in, git:// drops,
# stale-cache flips across 5.0, direct 404 reversals, and OSV version splits.
PACKAGES = [
    ("golang", "github.com/inconshreveable/mousetrap", "mousetrap (go)"),
    ("golang", "github.com/mattn/go-isatty", "go-isatty (go)"),
    ("golang", "github.com/mitchellh/copystructure", "copystruct (go)"),
    ("golang", "github.com/fatih/color", "fatih/color (go)"),
    ("npm", "debug", "debug* (npm)"),
    ("npm", "has-symbols", "has-sym (npm)"),
    ("npm", "hasown", "hasown (npm)"),
    ("npm", "minimatch", "minimatch+ (npm)"),
    ("pypi", "python-dateutil", "dateutil (py)"),
    ("pypi", "click", "click (py)"),
    ("golang", "go.opentelemetry.io/otel/sdk/log", "otel/log+ (go)"),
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

    total_shared = len(direct)
    trans_only = sum(1 for r in direct.values() if r["depth_role"] == "transitive_only")
    mixed = sum(1 for r in direct.values() if r["depth_role"] == "mixed")
    direct_only = sum(1 for r in direct.values() if r["depth_role"] == "direct_only")
    splits = sum(1 for r in direct.values() if int(r["version_count"]) >= 2)

    W, H = 1060, 535

    ax1_x0, ax1_y0 = 64, 78
    ax1_w, ax1_h = 640, 290
    ax1_y1 = ax1_y0 + ax1_h

    ax2_x0, ax2_y0 = 768, 118
    ax2_w = 252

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
        "  .tick { font-size: 10px; fill: #333333; }",
        "  .val { font-size: 9px; font-weight: 600; fill: #222222; paint-order: stroke; stroke: #ffffff; stroke-width: 2.5px; stroke-linejoin: round; }",
        "  .miss { font-size: 8px; font-weight: 700; fill: #991b1b; }",
        "  .foot { font-size: 10px; fill: #444444; }",
        "  .legend { font-size: 10px; fill: #222222; }",
        "</style>",
        f'<rect width="{W}" height="{H}" fill="#ffffff"/>',
        '<text x="24" y="30" class="fig-title">Shared Dependencies Across Go, npm, and PyPI (18 Syft SBOMs): Direct Scorecard vs. GUAC v1.1.0</text>',
        f'<text x="{ax1_x0}" y="62" class="panel-title">(a) Key shared deps: Direct Scorecard API vs. GUAC deps.dev cache</text>',
    ]

    for t in range(0, 11, 2):
        ty = y_score(t)
        lines.append(f'<line x1="{ax1_x0}" y1="{ty:.1f}" x2="{ax1_x0 + ax1_w}" y2="{ty:.1f}" stroke="#e5e7eb" stroke-width="1"/>')
        lines.append(f'<line x1="{ax1_x0 - 4}" y1="{ty:.1f}" x2="{ax1_x0}" y2="{ty:.1f}" stroke="#222222" stroke-width="1"/>')
        lines.append(f'<text x="{ax1_x0 - 8}" y="{ty + 3.5:.1f}" text-anchor="end" class="tick">{t}</text>')

    lines.append(
        f'<text x="20" y="{ax1_y0 + ax1_h / 2:.1f}" text-anchor="middle" class="tick" '
        f'transform="rotate(-90 20 {ax1_y0 + ax1_h / 2:.1f})">OpenSSF Scorecard (0-10)</text>'
    )

    y5 = y_score(5.0)
    lines.append(f'<line x1="{ax1_x0}" y1="{y5:.1f}" x2="{ax1_x0 + ax1_w}" y2="{y5:.1f}" stroke="#666666" stroke-width="1.2" stroke-dasharray="4,3"/>')
    lines.append(f'<text x="{ax1_x0 + 6}" y="{y5 - 5:.1f}" text-anchor="start" class="foot">cutoff = 5.0</text>')

    n = len(PACKAGES)
    slot_w = ax1_w / n
    bar_w = 19

    for i, (eco, pkg, short_label) in enumerate(PACKAGES):
        cx = ax1_x0 + (i + 0.5) * slot_w
        d_sc = to_float(direct[(eco, pkg)]["scorecard_score"])
        g_sc = to_float(guac[(eco, pkg)]["guac_scorecard"])
        g_raw = guac[(eco, pkg)]["guac_scorecard"]

        bx1 = cx - bar_w - 1.2
        if d_sc is not None:
            by = y_score(d_sc)
            bh = ax1_y1 - by
            lines.append(f'<rect x="{bx1:.1f}" y="{by:.1f}" width="{bar_w}" height="{bh:.1f}" fill="#2b6cb0" stroke="#1a365d" stroke-width="0.8"/>')
            lines.append(f'<text x="{bx1 + bar_w/2:.1f}" y="{by - 4:.1f}" text-anchor="middle" class="val">{d_sc:.1f}</text>')
        else:
            stub_h = 18
            lines.append(f'<rect x="{bx1:.1f}" y="{ax1_y1 - stub_h:.1f}" width="{bar_w}" height="{stub_h}" fill="url(#hatch)" stroke="#991b1b" stroke-width="0.9"/>')
            lines.append(f'<text x="{bx1 + bar_w/2:.1f}" y="{ax1_y1 - stub_h - 4:.1f}" text-anchor="middle" class="miss">404</text>')

        bx2 = cx + 1.2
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

        lines.append(f'<line x1="{cx:.1f}" y1="{ax1_y1}" x2="{cx:.1f}" y2="{ax1_y1 + 4}" stroke="#222222" stroke-width="1"/>')
        lines.append(
            f'<text x="{cx + 2:.1f}" y="{ax1_y1 + 14}" text-anchor="end" class="tick" '
            f'transform="rotate(-34 {cx + 2:.1f} {ax1_y1 + 14})">{escape(short_label)}</text>'
        )

    lines.append(f'<line x1="{ax1_x0}" y1="{ax1_y0}" x2="{ax1_x0}" y2="{ax1_y1}" stroke="#111111" stroke-width="1.2"/>')
    lines.append(f'<line x1="{ax1_x0}" y1="{ax1_y1}" x2="{ax1_x0 + ax1_w}" y2="{ax1_y1}" stroke="#111111" stroke-width="1.2"/>')

    lx, ly = ax1_x0 + 10, ax1_y0 + 6
    lines.append(f'<rect x="{lx}" y="{ly}" width="246" height="60" fill="#ffffff" stroke="#888888" stroke-width="0.8"/>')
    lines.append(f'<rect x="{lx + 8}" y="{ly + 8}" width="12" height="10" fill="#2b6cb0" stroke="#1a365d" stroke-width="0.8"/>')
    lines.append(f'<text x="{lx + 26}" y="{ly + 16}" class="legend">Direct Scorecard API (Dec 2026)</text>')
    lines.append(f'<rect x="{lx + 8}" y="{ly + 24}" width="12" height="10" fill="#dd8428" stroke="#7c2d12" stroke-width="0.8"/>')
    lines.append(f'<text x="{lx + 26}" y="{ly + 32}" class="legend">GUAC v1.1.0 deps.dev (2026-08-24)</text>')
    lines.append(f'<rect x="{lx + 8}" y="{ly + 40}" width="12" height="10" fill="url(#hatch)" stroke="#991b1b" stroke-width="0.8"/>')
    lines.append(f'<text x="{lx + 26}" y="{ly + 48}" class="legend">Missing (404) or dropped (guac#3362)</text>')

    # Panel B (Right): Depth role + version-split breakdown across all 194 shared deps
    lines.append(f'<text x="{ax2_x0 - 18}" y="62" class="panel-title">(b) Depth &amp; splits ({total_shared} shared deps)</text>')
    lines.append(f'<text x="{ax2_x0 - 18}" y="80" class="foot">18 SBOMs -> 774 deps -> 1,525 GUAC edges</text>')

    summary_bars = [
        ("Transitive only (depth 2+)", trans_only, "#2b6cb0", "#1a365d"),
        ("Mixed (direct + transitive)", mixed, "#dd8428", "#7c2d12"),
        ("Direct only (depth 1)", direct_only, "#64748b", "#334155"),
        ("Version splits across roots", splits, "#dc2626", "#7f1d1d"),
    ]
    row_step = 48
    for idx, (label, count, fill, stroke) in enumerate(summary_bars):
        ry = ax2_y0 + idx * row_step
        bw = (count / float(total_shared)) * ax2_w
        lines.append(f'<text x="{ax2_x0 - 18}" y="{ry - 5}" class="tick" style="font-weight:600">{escape(label)}</text>')
        lines.append(f'<rect x="{ax2_x0 - 18}" y="{ry}" width="{ax2_w}" height="20" fill="#f3f4f6" stroke="#d1d5db" stroke-width="0.8"/>')
        lines.append(f'<rect x="{ax2_x0 - 18}" y="{ry}" width="{bw:.1f}" height="20" fill="{fill}" stroke="{stroke}" stroke-width="0.8"/>')
        pct = round(100 * count / total_shared)
        lines.append(f'<text x="{ax2_x0 - 18 + bw + 6:.1f}" y="{ry + 14}" class="val">{count}/{total_shared} ({pct}%)</text>')

    by_box = ax2_y0 + len(summary_bars) * row_step + 12
    lines.append(f'<rect x="{ax2_x0 - 18}" y="{by_box}" width="290" height="72" fill="#fafafa" stroke="#cccccc" stroke-width="0.9"/>')
    lines.append(f'<text x="{ax2_x0 - 9}" y="{by_box + 17}" class="val">Live GUAC v1.1.0 findings (18 SBOMs):</text>')
    lines.append(f'<text x="{ax2_x0 - 9}" y="{by_box + 33}" class="foot">- Syft CDX 1.7 rejected (0/18); 1.6 = 18/18</text>')
    lines.append(f'<text x="{ax2_x0 - 9}" y="{by_box + 48}" class="foot">- 21 npm repos dropped on git:// (PR #3363)</text>')
    lines.append(f'<text x="{ax2_x0 - 9}" y="{by_box + 63}" class="foot">- go.googlesource.com lacks Scorecard in GUAC</text>')

    lines.append('<text x="24" y="498" class="foot">* debug is pulled by 4 of 6 npm roots (Scorecard 2.8) yet dropped by GUAC git:// parser (filed guac#3362, fix PR #3363).</text>')
    lines.append('<text x="24" y="514" class="foot">+ All 4 OSV-affected shared deps are version-split: minimatch (npm), otel/sdk/log (Go, 9.4 Scorecard!), x/net, and x/crypto.</text>')

    lines.append("</svg>")

    os.makedirs(os.path.dirname(OUT_SVG), exist_ok=True)
    with open(OUT_SVG, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    print(f"Wrote {OUT_SVG}")


if __name__ == "__main__":
    main()
