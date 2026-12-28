"""`zeroday doctor` — environment self-check for any OS.

Production-readiness means a user on Windows Server, Debian, or macOS can run
one command and immediately see what zeroday can do on their machine. Doctor
reports (and always exits 0 — it diagnoses, never fails):

* platform facts (OS, release, Python) and whether the venv is sane
* external tool availability (recon + adapter tools)
* optional extras (semgrep, Playwright browser channels, gh CLI)
* LLM configuration (which env vars are set — never their values)
* writable state directories (~/.zeroday for skills/knowledge/reports)

The report is also available as JSON (``--json``) for automation.
"""

from __future__ import annotations

import json
import os
import platform
import shutil
import sys
import tempfile
from pathlib import Path

# Tools zeroday can use, grouped by the capability they unlock.
TOOL_GROUPS: dict[str, list[str]] = {
    "recon": ["subfinder", "sublist3r", "assetfinder", "amass", "gau",
              "waybackurls", "httpx", "naabu", "masscan", "nmap"],
    "attack-adapters": ["dalfox", "sqlmap", "katana", "nuclei", "ffuf"],
    "legacy-toolchain": ["whatweb"],
    "extras": ["semgrep", "gh", "googler", "ddgr", "playwright"],
}

LLM_VARS = [
    "PENTEST_LLM_PROVIDER", "PENTEST_LLM_API_KEY", "PENTEST_LLM_BASE_URL",
    "PENTEST_LLM_MODEL", "PENTEST_LLM_ENGINES",
    "PENTEST_LLM_DEEPSEEK_API_KEY", "DEEPSEEK_API_KEY",
    "PENTEST_LLM_OPENROUTER_API_KEY", "OPENROUTER_API_KEY",
    "PENTEST_LLM_KIMI_API_KEY", "MOONSHOT_API_KEY", "KIMI_API_KEY",
    "PENTEST_LLM_OLLAMA_API_KEY", "OLLAMA_API_KEY",
    "PENTEST_LLM_ANTHROPIC_API_KEY", "ANTHROPIC_API_KEY", "CLAUDE_API_KEY",
    "PENTEST_LLM_FALLBACK_API_KEY", "PENTEST_LLM_FALLBACK_BASE_URL",
    "PENTEST_LLM_FALLBACK_MODEL", "PENTEST_GUARD", "OPENAI_API_KEY",
]


def _check_writable(d: Path) -> dict:
    try:
        d.mkdir(parents=True, exist_ok=True)
        probe = d / f".doctor-{os.getpid()}"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
        return {"path": str(d), "writable": True}
    except OSError as e:
        return {"path": str(d), "writable": False, "error": str(e)}


def run_checks() -> dict:
    """Run every check and return a JSON-serializable report."""
    tools = {
        group: {t: bool(shutil.which(t)) for t in names}
        for group, names in TOOL_GROUPS.items()
    }
    present = sorted(
        t for group in tools.values() for t, ok in group.items() if ok)

    llm = {v: bool(os.environ.get(v)) for v in LLM_VARS}
    for var in sorted(v for v in os.environ if v.startswith("PENTEST_LLM_ENGINE_")):
        llm[var] = bool(os.environ.get(var))

    state_dirs = [
        _check_writable(Path.home() / ".zeroday"),
        _check_writable(Path(tempfile.gettempdir())),
    ]

    return {
        "platform": {
            "os": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
            "python": platform.python_version(),
            "python_ok": sys.version_info >= (3, 10),
            "executable": sys.executable,
        },
        "tools_present": present,
        "tools": tools,
        "llm": llm,
        "state_dirs": state_dirs,
    }


def format_text(report: dict) -> str:
    """Render the report as human-readable text."""
    p = report["platform"]
    lines = [
        "zeroday doctor — environment self-check",
        "",
        f"Platform : {p['os']} {p['release']} ({p['machine']})",
        f"Python   : {p['python']}  ({'OK' if p['python_ok'] else 'TOO OLD — need 3.10+'})",
        f"Exe      : {p['executable']}",
        "",
        "External tools:",
    ]
    for group, tools in report["tools"].items():
        have = [t for t, ok in tools.items() if ok]
        missing = [t for t, ok in tools.items() if not ok]
        line = f"  {group:<17} "
        line += ("present: " + ", ".join(have)) if have else "none present"
        if missing and have:
            line += f"   (missing: {', '.join(missing)})"
        lines.append(line)
    lines.append("")
    lines.append("LLM configuration (set/unset, values never shown):")
    for var, is_set in report["llm"].items():
        lines.append(f"  {var:<34} {'set' if is_set else '—'}")
    lines.append("")
    lines.append("State directories:")
    for d in report["state_dirs"]:
        ok = "writable" if d["writable"] else f"NOT WRITABLE ({d.get('error', '')})"
        lines.append(f"  {d['path']:<50} {ok}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    argv = argv if argv is not None else sys.argv[1:]
    report = run_checks()
    if "--json" in argv:
        print(json.dumps(report, indent=2))
    else:
        print(format_text(report))
    return 0
