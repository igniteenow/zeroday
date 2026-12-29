"""Startup banner shared by the one-shot CLI and the interactive agent shell.

One look, everywhere: a framed wordmark plus an aligned engagement brief
(target, brain, engine posture, scope note). Unicode box drawing when the
console supports it, plain ASCII otherwise — legacy Windows consoles with a
non-UTF codepage must never crash on a banner.
"""

from __future__ import annotations

import sys

_WORDMARK = "zeroday · autonomous penetration-testing agent"


def _unicode_ok() -> bool:
    enc = (getattr(sys.stdout, "encoding", None) or "").lower()
    return "utf" in enc


def _frame(lines: list[str]) -> str:
    w = max(len(line) for line in lines)
    if _unicode_ok():
        top, bar, bot = "┌" + "─" * (w + 2) + "┐", "│", "└" + "─" * (w + 2) + "┘"
    else:
        top, bar, bot = "+" + "-" * (w + 2) + "+", "|", "+" + "-" * (w + 2) + "+"
    body = [f"{bar} {line.ljust(w)} {bar}" for line in lines]
    return "\n".join([top, *body, bot])


def wordmark() -> str:
    """The framed product mark printed once at session start."""
    return _frame([_WORDMARK])


def _kv(label: str, value: str) -> str:
    return f"   {label:<8}{value}"


def engagement_brief(
    target: str,
    *,
    brain: str,
    guard: str | None = None,
    engine: str | None = None,
) -> str:
    """The aligned key/value block under the wordmark: what is being hunted,
    with which brain, under which rules."""
    lines = [_kv("target", target), _kv("brain", brain)]
    if guard:
        lines[1] += f"   guard {guard}"
    if engine:
        lines.append(_kv("engine", engine))
    lines.append(_kv("scope", "authorized targets only — "
                              "every finding carries request/response evidence"))
    return "\n".join(lines)
