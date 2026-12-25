"""Generate true, data-driven SVG benchmark charts directly from benchmarks/results.json."""

from __future__ import annotations

import html
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RES_PATH = ROOT / "benchmarks" / "results.json"
ASSETS = ROOT / "docs" / "assets"
ASSETS.mkdir(parents=True, exist_ok=True)


def render_accuracy_svg(runs: list[dict], host: dict) -> str:
    width, bar_h, gap, top_pad, left_pad = 860, 38, 16, 70, 290
    height = top_pad + len(runs) * (bar_h + gap) + 50
    max_bar_w = 430

    colors = {
        "deterministic_plus_global_kb": "#10b981",
        "neuro_symbolic_rag_plus_llm": "#38bdf8",
        "standalone_raw_llm": "#f97316",
    }

    bars = []
    for i, r in enumerate(runs):
        y = top_pad + i * (bar_h + gap)
        pct = float(r["accuracy_pct"])
        bw = max(6, round(max_bar_w * (pct / 100.0), 1))
        col = colors.get(r["mode"], "#94a3b8")
        label = html.escape(r["model"])
        score_txt = f"{pct:.1f}% ({r['total_score']}/{r['total_max']}) • {r['total_seconds']}s"
        bars.append(
            f'<text x="{left_pad - 12}" y="{y + 24}" text-anchor="end" fill="#e2e8f0" '
            f'font-family="Segoe UI, Arial, sans-serif" font-size="13" font-weight="600">{label}</text>'
            f'<rect x="{left_pad}" y="{y + 4}" width="{max_bar_w}" height="{bar_h - 8}" rx="6" fill="#161b22" stroke="#30363d"/>'
            f'<rect x="{left_pad}" y="{y + 4}" width="{bw}" height="{bar_h - 8}" rx="6" fill="{col}"/>'
            f'<text x="{left_pad + bw + 10}" y="{y + 24}" fill="#f8fafc" '
            f'font-family="Consolas, monospace" font-size="12" font-weight="700">{html.escape(score_txt)}</text>'
        )

    host_txt = f"{host.get('os_detail', '')} • {host.get('arch', '')} • {host.get('ram_total_gb', '?')} GB RAM"
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" height="{height}">
  <rect width="{width}" height="{height}" rx="12" fill="#0d1117" stroke="#30363d" stroke-width="1.5"/>
  <text x="{width // 2}" y="32" text-anchor="middle" fill="#f0f6fc" font-family="Segoe UI, Arial, sans-serif" font-size="16" font-weight="700">
    Measured SecOps Ground-Truth Accuracy &amp; Latency (5-Domain Suite, 21 Checks)
  </text>
  <text x="{width // 2}" y="52" text-anchor="middle" fill="#8b949e" font-family="Segoe UI, Arial, sans-serif" font-size="11">
    Hardware: {html.escape(host_txt)} | Source: benchmarks/results.json
  </text>
  {''.join(bars)}
  <text x="{width // 2}" y="{height - 16}" text-anchor="middle" fill="#8b949e" font-family="Segoe UI, Arial, sans-serif" font-size="11">
    Green = Deterministic+KB | Blue = Hybrid RAG+LLM | Orange = Standalone Raw Ollama Model
  </text>
</svg>
"""


def render_domain_heatmap_svg(runs: list[dict]) -> str:
    tasks = [("triage", "CVE/EPSS/OSV"), ("taint", "AST Taint"), ("docker", "Docker+Patch"), ("kernel", "Kernel sysctl"), ("bugs", "App Bugs")]
    width = 860
    row_h = 40
    top_pad = 78
    height = top_pad + len(runs) * row_h + 36
    left_pad = 260
    col_w = 114

    headers = "".join(
        f'<text x="{left_pad + idx * col_w + col_w // 2}" y="58" text-anchor="middle" fill="#93c5fd" '
        f'font-family="Segoe UI, Arial, sans-serif" font-size="12" font-weight="700">{html.escape(title)}</text>'
        for idx, (_, title) in enumerate(tasks)
    )

    rows_svg = []
    for r_i, r in enumerate(runs):
        y = top_pad + r_i * row_h
        rows_svg.append(
            f'<text x="{left_pad - 12}" y="{y + 24}" text-anchor="end" fill="#e2e8f0" '
            f'font-family="Segoe UI, Arial, sans-serif" font-size="12" font-weight="600">{html.escape(r["model"])}</text>'
        )
        for c_i, (key, _) in enumerate(tasks):
            t = r["tasks"][key]
            pts, mx = t["score"], t["max"]
            ratio = pts / mx if mx else 0
            bg = "#064e3b" if ratio == 1 else ("#78350f" if ratio >= 0.6 else "#7f1d1d")
            fg = "#6ee7b7" if ratio == 1 else ("#fde68a" if ratio >= 0.6 else "#fca5a5")
            x = left_pad + c_i * col_w + 6
            rows_svg.append(
                f'<rect x="{x}" y="{y + 5}" width="{col_w - 12}" height="{row_h - 10}" rx="6" fill="{bg}" stroke="#30363d"/>'
                f'<text x="{x + (col_w - 12) // 2}" y="{y + 25}" text-anchor="middle" fill="{fg}" '
                f'font-family="Consolas, monospace" font-size="12" font-weight="700">{pts}/{mx} ({t["seconds"]}s)</text>'
            )

    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" height="{height}">
  <rect width="{width}" height="{height}" rx="12" fill="#0d1117" stroke="#30363d" stroke-width="1.5"/>
  <text x="{width // 2}" y="30" text-anchor="middle" fill="#f0f6fc" font-family="Segoe UI, Arial, sans-serif" font-size="16" font-weight="700">
    Per-Domain Score Breakdown &amp; Wall-Clock Time (Measured Locally)
  </text>
  {headers}
  {''.join(rows_svg)}
</svg>
"""


def main() -> None:
    data = json.loads(RES_PATH.read_text(encoding="utf-8"))
    runs = data["runs"]
    host = data["host"]
    (ASSETS / "benchmark_accuracy.svg").write_text(render_accuracy_svg(runs, host), encoding="utf-8")
    (ASSETS / "benchmark_domains.svg").write_text(render_domain_heatmap_svg(runs), encoding="utf-8")
    print("Generated SVG charts in docs/assets/")


if __name__ == "__main__":
    main()
