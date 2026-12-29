"""Terminal presentation: semantic color + the engagement scorecard.

The 2026 agent-CLI consensus (Claude Code, Codex, Aider, Goose) is:
line-based output (scrollback is sacred — no repaints, no alt-screen),
foreground-only ANSI-16 color that defers to the user's theme, auto-off when
not a TTY or when NO_COLOR is set, and one clean summary surface at the end
instead of a wall of ad-hoc headers. This module is exactly that.
"""

from __future__ import annotations

import os
import sys

# ANSI-16 foregrounds per severity — foreground-only, never sets background.
_SEV_COLOR = {
    "critical": "91",  # bright red
    "high": "31",      # red
    "medium": "33",    # yellow
    "low": "36",       # cyan
    "info": "90",      # bright black (grey)
}
_DIM = "90"
_BOLD = "1"
_RESET = "0"


def supports_color() -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    return bool(getattr(sys.stdout, "isatty", lambda: False)())


def paint(text: str, *codes: str) -> str:
    if not supports_color() or not codes:
        return text
    return f"\x1b[{';'.join(codes)}m{text}\x1b[{_RESET}m"


def sev(text: str, severity: str) -> str:
    return paint(text, _SEV_COLOR.get(severity, _DIM))


def dim(text: str) -> str:
    return paint(text, _DIM)


def bold(text: str) -> str:
    return paint(text, _BOLD)


def _box(lines: list[str], title: str = "") -> str:
    """A single rounded panel, width-fit, with an optional title row."""
    width = max((len(_strip(line)) for line in lines), default=0)
    width = max(width, len(title) + 4)
    top = "╭─ " + title + " " + "─" * (width - len(title) - 1) + "╮" if title else \
        "╭" + "─" * (width + 2) + "╮"
    body = ["│ " + line + " " * (width - len(_strip(line))) + " │" for line in lines]
    bot = "╰" + "─" * (width + 2) + "╯"
    return "\n".join([top, *body, bot])


def _strip(text: str) -> str:
    import re
    return re.sub(r"\x1b\[[0-9;]*m", "", text)


def scorecard(result: dict) -> str:
    """The end-of-engagement panel: findings, proof, coverage, cost, reports."""
    findings = result.get("findings") or []
    info = result.get("info") or {}
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    confirmed = 0
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
        if f.confidence == "confirmed":
            confirmed += 1
    sev_parts = " · ".join(f"{counts[s]} {s}" for s in
                           ("critical", "high", "medium", "low", "info") if counts[s])
    lines = [
        f"{bold('findings')}    {len(findings)}"
        + (f"   ({sev_parts})" if sev_parts else ""),
        f"{bold('proven')}      {confirmed} confirmed with reproducible evidence",
    ]
    matrix = ((info.get("coverage") or {}).get("bug_classes") or {})
    summary = matrix.get("_summary") or {}
    if summary:
        lines.append(
            f"{bold('coverage')}    {summary.get('tested', 0)}/{summary.get('classes', 0)} "
            f"bug classes fully tested ({summary.get('pct', 0)}%) — "
            f"{summary.get('unknown', 0)} partial/unknown, never assumed safe")
    chains = [f for f in findings if "chain-composition" in (f.tags or [])]
    if chains:
        lines.append(f"{bold('chains')}      {len(chains)} multi-bug attack path(s) composed")
    duration = info.get("duration_s")
    requests = info.get("requests_made")
    if duration is not None:
        cost = f"{duration:.0f}s"
        if requests:
            cost += f" · {requests:,} requests"
        lines.append(f"{bold('cost')}        {cost}")
    paths = result.get("paths") or {}
    if paths:
        lines.append(bold("reports"))
        lines += [f"  {kind}: {path}" for kind, path in paths.items()]
    return _box(lines, "engagement scorecard")
