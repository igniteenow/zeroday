"""zeroday assistant — the single chat controller behind the deck.

Every message submitted in the TUI routes through :class:`ChatController`:
ordinary questions go to the chat model; supported local defensive requests
go to explicitly registered handlers. Handlers are pure Python built on the
existing modules — config rules come from ``config.py`` (KNOWN_PROVIDERS,
CONFIG_VERSION, looks_like_secret, provider_key_env), report reading targets
the JSON shape ``report.py`` writes. No shell, no network, no agent runtime.

Conversation context is kept so follow-ups work: "check this one too"
re-runs the last handler on the last (or newly named) file, and a request
missing its file is held as *pending* — the next message carrying a path
resumes the original request instead of forcing the user to repeat it.
"""

from __future__ import annotations

import json
import os
import re
from collections import Counter
from dataclasses import dataclass, field

from .config import (CONFIG_VERSION, KNOWN_PROVIDERS, looks_like_secret,
                     provider_key_env)

# A token that looks like a local file path (POSIX or Windows).
_PATH_TOKEN = re.compile(
    r"(?:[A-Za-z]:[\\/][^\s'\"`]+|~[/\\][^\s'\"`]*|\.{1,2}[/\\][^\s'\"`]+|"
    r"/[^\s'\"`]+|[^\s'\"`]+\.(?:json|ya?ml|toml|ini|cfg|conf|txt))",
    re.IGNORECASE)

_CHECK_WORDS = re.compile(r"\b(check|review|validate|audit|inspect)\b",
                          re.IGNORECASE)
_CONFIG_WORDS = re.compile(r"\b(config|configuration|settings)\b",
                           re.IGNORECASE)
_REPORT_WORDS = re.compile(r"\b(report|findings)\b", re.IGNORECASE)
_SUMMARY_WORDS = re.compile(r"\b(summar\w*|overview|digest|recap)\b",
                            re.IGNORECASE)
_FOLLOWUP = re.compile(r"\b(this one too|this too|too\b|again|same for|"
                       r"and this one|next one)\b", re.IGNORECASE)

_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _extract_path(text: str) -> str | None:
    """First path-shaped token in the message, or None."""
    m = _PATH_TOKEN.search(text)
    if not m:
        return None
    return m.group(0).strip("`'\".,;")


@dataclass
class HandlerResult:
    ok: bool
    chat: str            # markdown shown in the Chat transcript
    result: str = ""     # short result for the final Activity step


@dataclass
class Routed:
    kind: str                              # chat | ask_file | handler
    handler: "Handler | None" = None
    args: dict = field(default_factory=dict)
    message: str = ""                      # ask_file prompt
    resumed: bool = False                  # continues a pending request


class Handler:
    """A registered local capability. Pure Python; report via `rep`."""

    name: str = ""
    label: str = ""
    needs_file: bool = True

    def match(self, text: str, ctx: "ChatController") -> dict | None:
        raise NotImplementedError

    def run(self, args: dict, rep) -> HandlerResult:
        raise NotImplementedError


class ConfigCheckHandler(Handler):
    """Read a user-selected local config file and check it against the
    required-settings rules that config.py itself enforces."""

    name = "config_check"
    label = "Config check"

    def match(self, text: str, ctx: "ChatController") -> dict | None:
        if _CHECK_WORDS.search(text) and _CONFIG_WORDS.search(text):
            return {"path": _extract_path(text)}
        return None

    def run(self, args: dict, rep) -> HandlerResult:
        raw_path = str(args.get("path") or "").strip()
        path = os.path.expanduser(raw_path)
        step = rep.begin("Reading local config")
        if not raw_path:
            rep.end(step, "failed", "no file selected")
            return HandlerResult(False, "⚠ No file selected — give me a path "
                                        "and I'll check it.", "no file")
        if not os.path.isfile(path):
            rep.end(step, "failed", "file not found")
            return HandlerResult(
                False,
                f"⚠ I couldn't open `{raw_path}` — file not found. Check the "
                f"path and ask me again.", "file not found")
        if os.path.getsize(path) > 1_000_000:
            rep.end(step, "failed", "file too large")
            return HandlerResult(
                False, f"⚠ `{raw_path}` is over 1 MB — I check config-sized "
                       f"files only.", "too large")
        try:
            raw = open(path, encoding="utf-8", errors="replace").read()
            data = json.loads(raw)
        except json.JSONDecodeError as e:
            rep.end(step, "failed", f"invalid JSON (line {e.lineno})")
            return HandlerResult(
                False, f"⚠ `{raw_path}` isn't valid JSON (line {e.lineno}: "
                       f"{e.msg}). I check JSON config files.", "invalid JSON")
        if not isinstance(data, dict):
            rep.end(step, "failed", "not a JSON object")
            return HandlerResult(False, f"⚠ `{raw_path}` holds JSON, but not "
                                        f"a settings object.", "not an object")
        rep.end(step, "completed", f"{os.path.getsize(path)} bytes")

        step = rep.begin("Checking required settings")
        problems = _config_problems(data)
        if problems:
            rep.end(step, "completed", f"{len(problems)} problems")
            lines = [f"Checked `{raw_path}` — **{len(problems)} problem"
                     f"{'s' if len(problems) != 1 else ''}**:"]
            lines += [f"{i}. {p}" for i, p in enumerate(problems, 1)]
            lines.append("Fix: run `zeroday setup`, or edit the file and ask "
                         "me to check it again.")
            return HandlerResult(True, "\n".join(lines),
                                 f"{len(problems)} problems")
        rep.end(step, "completed", "all required settings present")
        return HandlerResult(
            True, f"Checked `{raw_path}` — **no problems.** Provider, model "
                  f"and key settings are consistent.", "clean")


class ReportSummaryHandler(Handler):
    """Summarize a zeroday report (the JSON shape report.py writes) from a
    path the user provides."""

    name = "report_summary"
    label = "Report summary"

    def match(self, text: str, ctx: "ChatController") -> dict | None:
        if _SUMMARY_WORDS.search(text) and _REPORT_WORDS.search(text):
            return {"path": _extract_path(text)}
        return None

    def run(self, args: dict, rep) -> HandlerResult:
        raw_path = str(args.get("path") or "").strip()
        path = os.path.expanduser(raw_path)
        step = rep.begin("Reading report")
        if not raw_path or not os.path.isfile(path):
            rep.end(step, "failed", "file not found")
            return HandlerResult(False, f"⚠ I couldn't open "
                                        f"`{raw_path or '(no file)'}` — file "
                                        f"not found.", "file not found")
        try:
            data = json.loads(open(path, encoding="utf-8",
                                   errors="replace").read())
        except json.JSONDecodeError as e:
            rep.end(step, "failed", f"invalid JSON (line {e.lineno})")
            return HandlerResult(False, f"⚠ `{raw_path}` isn't valid JSON "
                                        f"(line {e.lineno}).", "invalid JSON")
        findings = data.get("findings") if isinstance(data, dict) else None
        if not isinstance(findings, list):
            rep.end(step, "failed", "not a zeroday report")
            return HandlerResult(False, f"⚠ `{raw_path}` has no findings "
                                        f"list — that isn't a zeroday report "
                                        f"JSON.", "not a report")
        rep.end(step, "completed", f"{os.path.getsize(path)} bytes")

        step = rep.begin("Summarizing findings")
        counts = Counter(str(f.get("severity", "info")).lower()
                         for f in findings if isinstance(f, dict))
        confirmed = sum(1 for f in findings
                        if isinstance(f, dict) and f.get("confidence") == "confirmed")
        ranked = sorted((f for f in findings if isinstance(f, dict)),
                        key=lambda f: _SEV_ORDER.get(
                            str(f.get("severity", "info")).lower(), 9))
        parts = [f"**{raw_path}** — {len(findings)} findings "
                 f"({confirmed} confirmed): " +
                 " · ".join(f"{counts[s]} {s}" for s in
                            ("critical", "high", "medium", "low", "info")
                            if counts.get(s)) if findings else
                 f"**{raw_path}** — 0 findings."]
        if ranked:
            parts.append("Top of the list:")
            for i, f in enumerate(ranked[:5], 1):
                sev = str(f.get("severity", "info")).lower()
                parts.append(f"{i}. **[{sev}]** {f.get('title', '?')}"
                             f" — `{f.get('endpoint', '')}`")
        rep.end(step, "completed", f"{len(findings)} findings")
        return HandlerResult(True, "\n".join(parts),
                             f"{len(findings)} findings")


def _config_problems(data: dict) -> list[str]:
    """The required-settings rules — built from config.py's own constants so
    the checker and the app can never disagree. Values are never printed."""
    problems: list[str] = []
    provider = data.get("provider", None)
    model = data.get("model", "")
    api_key = data.get("api_key", "")
    base_url = str(data.get("base_url", "") or "")

    version = data.get("version")
    if not isinstance(version, int):
        problems.append("**version** — missing (run `zeroday setup` to write "
                        "a current config)")
    elif version < CONFIG_VERSION:
        problems.append(f"**version** — {version} is older than the current "
                        f"{CONFIG_VERSION} (run `zeroday setup` to migrate)")

    if provider is None:
        problems.append("**provider** — missing")
    elif provider not in KNOWN_PROVIDERS:
        problems.append(f"**provider** — `{provider}` isn't a known provider "
                        f"({', '.join(p or 'none' for p in KNOWN_PROVIDERS)})")

    if provider:
        if not model:
            problems.append("**model** — missing")
        elif looks_like_secret(str(model)):
            problems.append("**model** — holds a key-shaped value (that's an "
                            "API key, not a model name — it belongs in "
                            "`api_key`)")
        if not api_key:
            env = provider_key_env(provider)
            hint = f" or set {env[0]}" if env else ""
            problems.append(f"**api_key** — missing: provider `{provider}` "
                            f"needs a key (add `api_key`{hint})")
        elif not looks_like_secret(str(api_key)) and len(str(api_key)) < 8:
            problems.append("**api_key** — present but too short to be a "
                            "real key")

    if base_url:
        if base_url.rstrip("/").endswith("/anthropic"):
            problems.append("**base_url** — ends in `/anthropic` (the "
                            "Anthropic-SDK endpoint; this client needs the "
                            "OpenAI-compatible base, e.g. "
                            "`https://api.deepseek.com`)")
        elif not base_url.startswith(("http://", "https://")):
            problems.append("**base_url** — must start with http:// or "
                            "https://")
    return problems


class ChatController:
    """The one entry point every submitted message goes through."""

    def __init__(self) -> None:
        self.handlers: list[Handler] = [ConfigCheckHandler(),
                                        ReportSummaryHandler()]
        self.pending: dict | None = None     # {"handler", "args"}
        self.last_handler: Handler | None = None
        self.last_file: str | None = None

    def route(self, text: str) -> Routed:
        # A pending request resumes when the user supplies the file.
        if self.pending is not None:
            path = _extract_path(text)
            if path:
                pending = self.pending
                self.pending = None
                return Routed("handler", pending["handler"],
                              {**pending["args"], "path": path}, resumed=True)
            if "cancel" in text.lower():
                self.pending = None
                return Routed("chat")
            return Routed("ask_file", self.pending["handler"],
                          self.pending["args"],
                          message=("I still need the file — give me the path, "
                                   "or say `cancel`."))

        # Follow-up on the last action: "check this one too".
        if self.last_handler is not None and _FOLLOWUP.search(text):
            path = _extract_path(text) or self.last_file
            if path:
                return Routed("handler", self.last_handler, {"path": path},
                              resumed=True)
            self.pending = {"handler": self.last_handler, "args": {}}
            return Routed("ask_file", self.last_handler, {},
                          message="Which file should I use? Give me the path.")

        for handler in self.handlers:
            args = handler.match(text, self)
            if args is None:
                continue
            if handler.needs_file and not args.get("path"):
                self.pending = {"handler": handler, "args": args}
                return Routed("ask_file", handler, args,
                              message="Which file should I check? Give me "
                                      "the path.")
            self.note_result(handler, args)
            return Routed("handler", handler, args)

        return Routed("chat")

    def note_result(self, handler: Handler, args: dict) -> None:
        self.last_handler = handler
        if args.get("path"):
            self.last_file = args["path"]
