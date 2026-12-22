"""Report output: JSON, Markdown, and a self-contained HTML report."""

from __future__ import annotations

import html
import json
from datetime import datetime, timezone

from .findings import Finding, sort_findings

SEVERITY_COLOR = {
    "critical": "#b91c1c",
    "high": "#ea580c",
    "medium": "#ca8a04",
    "low": "#2563eb",
    "info": "#64748b",
}


def _summary(findings: list[Finding]) -> dict:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return counts


def _toolchain_lines(info: dict) -> list[str]:
    tc = info.get("toolchain") or {}
    lines: list[str] = []
    for tool, data in tc.items():
        if not isinstance(data, dict):
            continue
        if tool == "nmap":
            ports = data.get("ports") or []
            lines.append(f"- nmap: {', '.join(ports) if ports else 'no open top-100 ports'}")
        elif tool == "nuclei":
            n = len(data.get("findings") or [])
            lines.append(f"- nuclei: {n} finding(s)")
        elif tool == "whatweb":
            raw = (data.get("raw") or "").strip().splitlines()
            lines.append(f"- whatweb: {raw[0] if raw else 'no output'}")
        elif tool == "ffuf":
            raw = (data.get("raw") or "").strip().splitlines()
            hits = [l for l in raw if l]
            lines.append(f"- ffuf: {len(hits)} match(es)")
    if not lines:
        lines.append("- (none of nmap/nuclei/ffuf/whatweb were detected on this host)")
    return lines


def _coverage_lines(coverage: dict) -> list[str]:
    """Render the coverage ledger: what ran, what was skipped, and why.

    This is the report's proof that no attack class was silently skipped —
    every registered module appears either in the run table or in the
    not-run list with an explicit reason.
    """
    lines = [
        "\n## Coverage ledger\n",
        f"{coverage.get('modules_run', 0)} of {coverage.get('modules_registered', 0)} "
        f"attack modules executed; {coverage.get('endpoints_enumerated', 0)} endpoints, "
        f"{coverage.get('surface_inputs', 0)} input surfaces enumerated.\n",
        "| Module | Runs | Findings |\n|---|---|---|",
    ]
    for name, rec in (coverage.get("run") or {}).items():
        lines.append(
            f"| {name} | {rec.get('runs', 0)} | {rec.get('findings', 0)} "
            f"({rec.get('outcome', '')}) |")
    not_run = coverage.get("not_run") or []
    if not_run:
        lines.append("\n**Not executed:**")
        for rec in not_run:
            lines.append(f"- `{rec.get('module')}` — {rec.get('reason')}")
    return lines


def _reasoning_lines(info: dict) -> list[str]:
    r = info.get("reasoning") or {}
    lines: list[str] = []
    if r.get("analysis"):
        lines.append("\n## Reasoning\n\n" + r["analysis"])
    hyps = r.get("hypotheses") or []
    if hyps:
        lines.append("\n## Hypotheses\n")
        for h in hyps:
            conf = h.get("confidence", "?")
            cls = h.get("class", "?")
            src = f" ({h['source']})" if h.get("source") == "llm" else ""
            lines.append(f"- **[{conf}]** `{cls}`{src} — {h.get('rationale', '')}")
    plan = r.get("plan") or []
    if plan:
        lines.append("\n## Attack plan (decision engine)\n")
        lines.append("| Priority | Module | Rationale |")
        lines.append("|---|---|---|")
        for s in plan:
            lines.append(f"| {s.get('priority', 0)} | `{s.get('module', '')}` | {s.get('rationale', '')} |")
    gaps = r.get("owasp_gaps") or []
    if gaps:
        lines.append("\n## OWASP Top 10 (2021) coverage gaps\n")
        lines.append("- " + ", ".join(gaps) + " (not actively testable / no surface observed)")
    pivots = info.get("pivot_trace") or []
    if pivots:
        lines.append("\n## Pivot trace (iterative loop)\n")
        for w in pivots:
            lines.append(f"- **Wave {w.get('wave')}**: {len(w.get('pivots') or [])} follow-up(s), "
                         f"{w.get('new_findings', 0)} new finding(s)")
            for p in w.get("pivots") or []:
                lines.append(f"  - `{p.get('class')}` @ {p.get('endpoint') or '/'}"
                             + (f" ({p.get('param')})" if p.get("param") else "")
                             + f" — {p.get('rationale', '')} [{p.get('source')}]")
    return lines


def to_json(findings: list[Finding], info: dict, target: str) -> str:
    payload = {
        "target": target,
        "generated": datetime.now(timezone.utc).isoformat(),
        "summary": _summary(findings),
        "executive_summary": info.get("executive_summary", ""),
        "recon": info,
        "findings": [f.as_dict() for f in sort_findings(findings)],
    }
    return json.dumps(payload, indent=2)


def to_markdown(findings: list[Finding], info: dict, target: str) -> str:
    lines = [f"# zeroday pentest report — {target}", ""]
    s = _summary(findings)
    lines.append(
        "## Summary\n\n"
        f"| Severity | Count |\n|---|---|\n"
        + "".join(f"| {k} | {v} |\n" for k, v in s.items())
    )
    if info.get("executive_summary"):
        lines.append("\n## Executive summary\n\n" + info["executive_summary"])
    if info.get("tech"):
        lines.append("\n## Fingerprint\n\n- " + "\n- ".join(sorted(set(info["tech"]))))
    if info.get("waf"):
        lines.append("\n## WAF / CDN detected\n\n- " + "\n- ".join(sorted(set(info["waf"]))))
    lines.append("\n## Toolchain\n\n" + "\n".join(_toolchain_lines(info)))
    lines.extend(_reasoning_lines(info))
    if info.get("coverage"):
        lines.extend(_coverage_lines(info["coverage"]))
    if info.get("tls"):
        lines.append("\n## TLS certificate\n\n- Subject: " + str(info["tls"].get("subject", "")))
        lines.append("- Issuer: " + str(info["tls"].get("issuer", "")))
        lines.append("- SANs: " + ", ".join(info["tls"].get("sans", [])))
    lines.append("\n## Findings\n")
    for f in sort_findings(findings):
        lines.append(f"### [{f.severity.upper()}] {f.title}")
        lines.append(f"- **Category:** {f.category}  \n- **Endpoint:** `{f.endpoint}`  \n- **Confidence:** {f.confidence}")
        lines.append(f"- **Description:** {f.description}")
        lines.append(f"- **Remediation:** {f.remediation}")
        if f.poc:
            lines.append(f"- **Reproduce:** `{f.poc}`")
        lines.append("")
    return "\n".join(lines)


def _reasoning_html(info: dict) -> str:
    r = info.get("reasoning") or {}
    parts = []
    if r.get("analysis"):
        parts.append(f'<div class="exec"><b>Reasoning:</b> {html.escape(r["analysis"])}</div>')
    hyps = r.get("hypotheses") or []
    if hyps:
        items = "".join(
            f'<li><b>[{html.escape(h.get("confidence", "?"))}]</b> <code>{html.escape(h.get("class", ""))}</code> — {html.escape(h.get("rationale", ""))}</li>'
            for h in hyps
        )
        parts.append(f'<h2>Hypotheses</h2><ul>{items}</ul>')
    plan = r.get("plan") or []
    if plan:
        rows = "".join(
            f'<tr><td>{s.get("priority", 0)}</td><td><code>{html.escape(s.get("module", ""))}</code></td>'
            f'<td>{html.escape(s.get("rationale", ""))}</td></tr>'
            for s in plan
        )
        parts.append(
            '<h2>Attack plan</h2><table><tr><th>Priority</th><th>Module</th><th>Rationale</th></tr>'
            + rows + "</table>"
        )
    gaps = r.get("owasp_gaps") or []
    if gaps:
        parts.append('<h2>OWASP coverage gaps</h2><p>' + html.escape(", ".join(gaps)) + "</p>")
    return "".join(parts)


def to_html(findings: list[Finding], info: dict, target: str) -> str:
    s = _summary(findings)
    rows = []
    for f in sort_findings(findings):
        color = SEVERITY_COLOR.get(f.severity, "#333")
        ev = f.evidence
        snippet = html.escape(ev.response_body[:600])
        rows.append(
            f"""
            <div class="finding">
              <span class="sev" style="background:{color}">{f.severity.upper()}</span>
              <span class="conf">{f.confidence}</span>
              <h3>{html.escape(f.title)}</h3>
              <div class="meta">category: {html.escape(f.category)} · {html.escape(f.endpoint)}</div>
              <p>{html.escape(f.description)}</p>
              <p class="fix"><strong>Fix:</strong> {html.escape(f.remediation)}</p>
              <p class="poc"><strong>Reproduce:</strong> <code>{html.escape(f.poc)}</code></p>
              <details><summary>Evidence ({ev.status})</summary><pre>{snippet}</pre></details>
            </div>
            """
        )
    summary_cells = "".join(
        f'<div class="cell"><b>{k}</b><br>{v}</div>' for k, v in s.items()
    )
    tech = ", ".join(sorted(set(info.get("tech", [])))) or "—"
    waf = ", ".join(sorted(set(info.get("waf", [])))) or "—"
    exec_summary = html.escape(info.get("executive_summary", "") or "—")
    return f"""<!doctype html>
<html><head><meta charset="utf-8"><title>zeroday — {html.escape(target)}</title>
<style>
 body{{font-family:-apple-system,Segoe UI,Roboto,sans-serif;margin:2rem;color:#111;background:#fafafa}}
 h1{{border-bottom:2px solid #ddd;padding-bottom:.5rem}}
 .summary{{display:flex;gap:1rem;margin:1rem 0}}
 .cell{{background:#fff;border:1px solid #ddd;border-radius:8px;padding:1rem;text-align:center;min-width:80px}}
 .finding{{background:#fff;border:1px solid #ddd;border-radius:8px;padding:1rem;margin:1rem 0}}
 .sev{{color:#fff;padding:.15rem .5rem;border-radius:4px;font-size:.8rem;font-weight:600}}
 .conf{{margin-left:.5rem;color:#666;font-size:.8rem}}
 .meta{{color:#555;font-size:.85rem;margin:.3rem 0}}
 .fix{{background:#fef9c3;padding:.5rem;border-radius:4px}}
 .poc{{background:#eef2ff;padding:.5rem;border-radius:4px;font-family:ui-monospace,monospace;font-size:.8rem;overflow-x:auto}}
 pre{{background:#f1f5f9;padding:.5rem;overflow:auto;white-space:pre-wrap}}
 details{{margin-top:.5rem}}
 .exec{{background:#eef2ff;border:1px solid #c7d2fe;border-radius:8px;padding:1rem;margin:1rem 0}}
</style></head><body>
<h1>zeroday pentest report — {html.escape(target)}</h1>
<div class="summary">{summary_cells}</div>
<div class="exec"><b>Executive summary:</b> {exec_summary}</div>
<p><b>Fingerprint:</b> {html.escape(tech)}</p>
<p><b>WAF / CDN:</b> {html.escape(waf)}</p>
{_reasoning_html(info)}
{''.join(rows)}
</body></html>"""
