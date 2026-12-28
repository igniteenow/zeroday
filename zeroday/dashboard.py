"""Self-contained dashboard renderer for zeroday reports.

ARTEX-style at-a-glance proof: severity totals, confirmed/proof rate, coverage
frontier, verification, and a filterable findings table with evidence hashes.
The dashboard embeds only a sanitized subset of the report — never provider key
material or raw transcripts.
"""

from __future__ import annotations

import argparse
import html
import json
import os
from datetime import datetime, timezone


def _esc(value) -> str:
    return html.escape(str(value), quote=True)


def _safe_json(data) -> str:
    return json.dumps(data, ensure_ascii=False).replace("</", "<\\/")


def _findings_subset(findings: list[dict]) -> list[dict]:
    out: list[dict] = []
    for f in findings or []:
        ev = f.get("evidence") or {}
        out.append({
            "id": f.get("id"),
            "title": f.get("title", ""),
            "severity": f.get("severity", "info"),
            "category": f.get("category", ""),
            "endpoint": f.get("endpoint", ""),
            "confidence": f.get("confidence", "suspected"),
            "tags": f.get("tags") or [],
            "poc": f.get("poc", ""),
            "sha256": ev.get("sha256", ""),
        })
    return out


def render_dashboard(report: dict) -> str:
    findings = report.get("findings") or []
    summary = report.get("summary") or {}
    recon = report.get("recon") or {}
    coverage = recon.get("coverage") or {}
    verification = recon.get("verification") or {}
    confirmed = sum(1 for f in findings if f.get("confidence") == "confirmed")
    total = len(findings)
    proof_rate = round(100.0 * confirmed / total, 1) if total else 0.0
    engine_noise = sum(
        1 for f in findings
        if f.get("category") == "engine" or "engine-error" in (f.get("tags") or [])
    )
    categories: dict[str, int] = {}
    for f in findings:
        categories[f.get("category") or "uncategorized"] = categories.get(f.get("category") or "uncategorized", 0) + 1

    data = {
        "target": report.get("target", ""),
        "generated": report.get("generated") or datetime.now(timezone.utc).isoformat(),
        "summary": summary,
        "total": total,
        "confirmed": confirmed,
        "proof_rate": proof_rate,
        "engine_noise": engine_noise,
        "coverage": {
            "modules_registered": coverage.get("modules_registered", 0),
            "modules_run": coverage.get("modules_run", 0),
            "stalled_cells": coverage.get("stalled_cells", 0),
            "untested_cells": coverage.get("untested_cells", 0),
        },
        "verification": {
            "checked": verification.get("checked", 0),
            "downgraded": verification.get("downgraded", 0),
        },
        "categories": categories,
        "findings": _findings_subset(findings),
    }

    sev_cards = "".join(
        f'<div class="card sev-{_esc(k)}"><b>{_esc(k)}</b><span>{int(v)}</span></div>'
        for k, v in summary.items()
    )
    cat_rows = "".join(
        "<tr>"
        f"<td>{_esc(name)}</td><td>{count}</td>"
        f"<td><div class='bar'><span style='width:{min(100, int(100 * count / max(1, total)))}%'></span></div></td>"
        "</tr>"
        for name, count in sorted(categories.items(), key=lambda item: (-item[1], item[0]))
    )
    finding_rows = "".join(
        "<tr>"
        f"<td><span class='pill sev-{_esc(f['severity'])}'>{_esc(f['severity'])}</span></td>"
        f"<td>{_esc(f['confidence'])}</td>"
        f"<td>{_esc(f['title'])}</td>"
        f"<td><code>{_esc(f['endpoint'])}</code></td>"
        f"<td>{_esc(', '.join(f['tags']))}</td>"
        f"<td><code>{_esc((f['sha256'] or '')[:16])}</code></td>"
        "</tr>"
        for f in data["findings"]
    )

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>zeroday dashboard — {_esc(data['target'])}</title>
<style>
:root{{color-scheme:dark;--bg:#0b1020;--panel:#121a2e;--muted:#93a4c3;--line:#263450}}
*{{box-sizing:border-box}}body{{margin:0;font:14px/1.45 system-ui,Segoe UI,Roboto,sans-serif;background:var(--bg);color:#e8eefc}}
a{{color:#8ab4ff}}header{{padding:24px 28px;border-bottom:1px solid var(--line);background:#0d1426}}
h1{{margin:0 0 6px;font-size:24px}}.muted{{color:var(--muted)}}.wrap{{padding:24px 28px}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:18px 0}}
.card{{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:14px}}
.card b{{display:block;text-transform:capitalize;color:var(--muted);font-weight:600}}.card span{{font-size:26px;font-weight:800}}
.sev-critical{{color:#ff6b6b}}.sev-high{{color:#ffa94d}}.sev-medium{{color:#ffd43b}}.sev-low{{color:#74c0fc}}.sev-info{{color:#b2becd}}
section{{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:16px;margin:16px 0}}
table{{width:100%;border-collapse:collapse}}th,td{{text-align:left;padding:8px;border-bottom:1px solid var(--line);vertical-align:top}}
th{{color:var(--muted);font-weight:700}}code{{color:#dbe7ff;word-break:break-all}}.pill{{display:inline-block;padding:2px 8px;border-radius:999px;background:#1d2a44}}
.bar{{height:8px;background:#223054;border-radius:99px;overflow:hidden}}.bar span{{display:block;height:100%;background:linear-gradient(90deg,#4dabf7,#63e6be)}}
input,select{{background:#0d1426;color:#e8eefc;border:1px solid var(--line);border-radius:10px;padding:8px;margin-right:8px}}
.small{{font-size:12px}}.ok{{color:#63e6be}}.warn{{color:#ffd43b}}
</style></head><body>
<header><h1>zeroday dashboard</h1><div class="muted">{_esc(data['target'])} · generated {_esc(data['generated'])}</div></header>
<div class="wrap">
  <div class="grid">
    <div class="card"><b>Total findings</b><span>{total}</span></div>
    <div class="card"><b>Confirmed</b><span class="ok">{confirmed}</span></div>
    <div class="card"><b>Proof rate</b><span class="ok">{proof_rate}%</span></div>
    <div class="card"><b>Engine noise</b><span class="{'ok' if engine_noise == 0 else 'warn'}">{engine_noise}</span></div>
    <div class="card"><b>Coverage frontier</b><span>{data['coverage']['modules_run']}/{data['coverage']['modules_registered']}</span></div>
    <div class="card"><b>Stalled / untested</b><span>{data['coverage']['stalled_cells']} / {data['coverage']['untested_cells']}</span></div>
    <div class="card"><b>Verification</b><span>{data['verification']['checked']} checked · {data['verification']['downgraded']} downgraded</span></div>
  </div>
  <div class="grid">{sev_cards}</div>
  <section><h2>Findings by category</h2><table><thead><tr><th>Category</th><th>Count</th><th></th></tr></thead><tbody>{cat_rows}</tbody></table></section>
  <section><h2>Findings <span class="muted small">Evidence SHA shown truncated; filter is client-side only</span></h2>
    <div style="margin:10px 0"><input id="q" placeholder="filter title/endpoint/tags" size="34">
    <select id="sev"><option value="">all severities</option><option>critical</option><option>high</option><option>medium</option><option>low</option><option>info</option></select>
    <select id="conf"><option value="">all confidence</option><option>confirmed</option><option>suspected</option></select></div>
    <table id="findings"><thead><tr><th>Severity</th><th>Confidence</th><th>Title</th><th>Endpoint</th><th>Tags</th><th>Evidence SHA</th></tr></thead><tbody>{finding_rows}</tbody></table>
  </section>
  <p class="muted small">Report subset embedded locally: no provider key values, no raw transcript.</p>
</div>
<script>
const DATA = {_safe_json(data)};
const rows = [...document.querySelectorAll('#findings tbody tr')];
function apply() {{
  const q = document.getElementById('q').value.toLowerCase();
  const sev = document.getElementById('sev').value;
  const conf = document.getElementById('conf').value;
  rows.forEach(r => {{
    const text = r.innerText.toLowerCase();
    r.style.display = (!q || text.includes(q)) && (!sev || r.cells[0].innerText === sev) && (!conf || r.cells[1].innerText === conf) ? '' : 'none';
  }});
}}
['q','sev','conf'].forEach(id => document.getElementById(id).addEventListener('input', apply));
</script>
</body></html>"""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="zeroday dashboard", description="Render a self-contained dashboard from a zeroday JSON report.")
    parser.add_argument("report", help="Path to zeroday-*.json report")
    parser.add_argument("--out", help="Output dashboard HTML path (default: <report>.dashboard.html)")
    args = parser.parse_args(argv)
    with open(args.report, encoding="utf-8") as fh:
        report = json.load(fh)
    out = args.out or (os.path.splitext(args.report)[0] + ".dashboard.html")
    with open(out, "w", encoding="utf-8", newline="") as fh:
        fh.write(render_dashboard(report))
    print(f"dashboard: {out}")
    return 0
