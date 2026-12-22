"""The agent's soul — its persistent identity and operating principles.

Layered, lowest-to-highest priority:

1. **Bundled** — the package's own ``SOUL.md`` (this agent's core identity).
2. **User** — ``~/.zeroday/SOUL.md``, layered on top (the operator's additions).
3. **Project** — ``./SOUL.md`` in the working directory (per-engagement rules).

The combined soul text is injected into the system prompt and shown in the
interactive shell, so the agent consistently *is* the same operator across
sessions rather than a blank harness re-told what it is each time.
"""

from __future__ import annotations

from pathlib import Path

_BUNDLED = Path(__file__).resolve().parent.parent / "SOUL.md"

_DEFAULT = """You are zeroday, an autonomous penetration-testing agent.
Work a serial kill chain (recon -> enumerate -> reason -> attack -> pivot ->
report). Prove every finding with evidence; never report an unverified claim.
Authorized targets only."""


def _read(p: Path) -> str:
    try:
        return p.read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def load_soul(extra_dirs: list[str] | None = None) -> str:
    """Return the combined soul text (bundled + user + project + extras)."""
    parts: list[str] = []
    bundled = _read(_BUNDLED)
    if bundled:
        parts.append(bundled)

    user = _read(Path.home() / ".zeroday" / "SOUL.md")
    if user:
        parts.append(user)

    try:
        project = _read(Path("SOUL.md"))
    except OSError:
        project = ""
    if project and project != bundled:
        parts.append(project)

    for d in extra_dirs or []:
        extra = _read(Path(d) / "SOUL.md")
        if extra:
            parts.append(extra)

    if not parts:
        return _DEFAULT
    return "\n\n---\n\n".join(parts)


def soul_paths() -> list[str]:
    """The files that contribute to the soul, for display/debugging."""
    out = []
    if _BUNDLED.is_file():
        out.append(str(_BUNDLED))
    user = Path.home() / ".zeroday" / "SOUL.md"
    if user.is_file():
        out.append(str(user))
    if Path("SOUL.md").is_file():
        out.append(str(Path("SOUL.md").resolve()))
    return out
