"""zeroday deck — Hermes-pattern terminal UI.

Layout mirrors the Hermes Agent TUI (NousResearch hermes-agent, ui-tui):

1. **Banner** — block-letter wordmark with the gold→amber→bronze gradient,
   then collapsible info sections (Tools open by default; Skills, System
   Prompt and Guard & Scope collapsed), each with a ▸/▾ chevron toggle.
2. **Transcript** — the conversation; hunts, chats and findings stream in as
   rows and scroll.
3. **Status line** — ``— ready | brain | hunts N · jobs M | clock | keys``.
4. **Composer** — the ``❯`` glyph and an input carrying a dim Try-hint.

The palette is Hermes' dark seed set verbatim (navy #101014, gold #FFD700,
amber #FFBF00, bronze #CD7F32, cream #FFF8DC). Cross-platform via Textual;
hunts and chat run in worker threads so a dead hunt never freezes the deck;
the 24/7 scheduler lives in a daemon thread.
"""

from __future__ import annotations

import re
import threading
import time
from urllib.parse import urlsplit

from rich.text import Text
from textual import work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, VerticalScroll
from textual.widgets import Input, Static

from .scheduler import Scheduler, add_job, load_jobs

# ---- Hermes dark palette (ui-tui/src/theme.ts DARK_SEEDS, verbatim) ------- #
BG = "#101014"
SURFACE = "#1a1a2e"
PRIMARY = "#FFD700"
ACCENT = "#FFBF00"
BORDER = "#CD7F32"
TEXT = "#FFF8DC"
MUTED = "#8a8a9a"
STATUS_GOOD = "#8FBC8F"
STATUS_WARN = "#FFD700"
SEV = {"critical": "#FF6B6B", "high": "#FF8C00", "medium": "#FFD700",
       "low": "#4dabf7", "info": MUTED}

THEME_CSS = """
Screen { background: #101014; color: #FFF8DC; }
#transcript { padding: 0 1; }
#banner { height: auto; padding: 0 1; }
.section { height: auto; padding: 0 1; }
.section:hover { background: #1a1a2e; }
.chat-row { height: auto; padding: 0 1; }
#statusline { height: 1; background: #1a1a2e; padding: 0 1; }
#composer-wrap { height: 3; background: #101014; padding: 0 1; }
#prompt-glyph { width: 2; content-align: left middle; color: #FFF8DC; text-style: bold; }
#composer { border: none; background: #101014; }
"""

# Block-letter wordmark (ANSI Shadow), same face as the Hermes banner.
LOGO_ART = [
    "███████╗███████╗██████╗  ██████╗ ██████╗  █████╗ ██╗   ██╗",
    "╚══███╔╝██╔════╝██╔══██╗██╔═══██╗██╔══██╗██╔══██╗╚██╗ ██╔╝",
    "  ███╔╝ █████╗  ██████╔╝██║   ██║██║  ██║███████║ ╚████╔╝ ",
    " ███╔╝  ██╔══╝  ██╔══██╗██║   ██║██║  ██║██╔══██║  ╚██╔╝  ",
    "███████╗███████╗██║  ██║╚██████╔╝██████╔╝██║  ██║   ██║   ",
    "╚══════╝╚══════╝╚═╝  ╚═╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═╝   ╚═╝   ",
]
# Hermes LOGO_GRADIENT [0,0,1,1,2,2] over [primary, accent, border].
LOGO_COLORS = [PRIMARY, PRIMARY, ACCENT, ACCENT, BORDER, BORDER]

WELCOME = "Type your message or /help for commands."  # Hermes brand.welcome

# A URL stops at whitespace, quotes and backticks (chat wrappers use them).
_TARGET_RE = re.compile(r"https?://[^\s'\"`<>]+", re.IGNORECASE)
# A bare host[:port][/path] typed on its own line is a target too.
_HOST_RE = re.compile(r"^[a-z0-9.-]+(?::\d+)?(?:/\S*)?$", re.IGNORECASE)
_HUNT_VERBS = ("hunt", "scan", "start", "attack")
_STRIP = "`\"' \t"
_TRAIL = ".,;:!?)]}"


def _plausible_host(bare: str) -> bool:
    """A bare token is a host only with a dot, a port, or the name localhost.

    Without this, any lowercase word ("hey", "hello") matches _HOST_RE and
    the deck launches a hunt on http://hey instead of answering the chat.
    """
    host = bare.split("/", 1)[0].lower()
    return host == "localhost" or ":" in host or "." in host


def _extract_target(text: str) -> str | None:
    """Pull a hunt target out of a deck message, or ``None``.

    A target is only taken from (a) a hunt/scan/start/attack command or
    (b) a message that is *nothing but* a bare URL or plausible host —
    pasted wrappers like ``@url:`https://target``` and plain chatter like
    "hey" never start a hunt. Backticks, quotes and trailing punctuation are
    stripped, and the result must survive urlsplit with a scheme and netloc.
    """
    text = text.strip()
    if not text:
        return None
    first = text.split(None, 1)[0].lower().lstrip("/")
    candidate = None
    if first in _HUNT_VERBS:
        m = _TARGET_RE.search(text)
        if m:
            candidate = m.group(0)
    else:
        bare = text.strip(_STRIP)
        if _TARGET_RE.fullmatch(bare):
            candidate = bare
        elif _HOST_RE.fullmatch(bare) and _plausible_host(bare):
            candidate = bare
    if not candidate:
        return None
    candidate = candidate.rstrip(_TRAIL)
    if "://" not in candidate:
        candidate = "http://" + candidate
    try:
        parts = urlsplit(candidate)
    except ValueError:
        return None
    if not parts.netloc:
        return None
    return candidate


class BannerSection(Static):
    """One collapsible banner section — Hermes ▸/▾ chevron toggle."""

    def __init__(self, key: str, title: str, body: list[str], *,
                 open: bool = False) -> None:
        super().__init__(id=f"section-{key}", classes="section", markup=True)
        self._title = title
        self._body = list(body)
        self._open = open

    def on_mount(self) -> None:
        self._render_section()

    def _render_section(self) -> None:
        chevron = "▾" if self._open else "▸"
        out = f"[{ACCENT}]{chevron} {self._title}[/]"
        if self._open and self._body:
            out += "\n" + "\n".join(f"  [{MUTED}]{line}[/]" for line in self._body)
        self.update(out)

    def on_click(self) -> None:
        self._open = not self._open
        self._render_section()


def _tool_lines() -> list[str]:
    try:
        from .agent_shell import build_tool_schemas
        names = [s["function"]["name"] for s in build_tool_schemas()]
    except Exception:
        names = []
    rows = []
    for i in range(0, len(names), 6):
        rows.append("  ".join(names[i:i + 6]))
    return rows or ["(tool registry unavailable)"]


def _skill_lines() -> list[str]:
    try:
        from .skills import SkillLibrary
        skills = SkillLibrary().list()
    except Exception:
        skills = []
    if not skills:
        return ["(none yet — skills are learned as hunts complete)"]
    rows = [f"{s.name} — {s.description}" for s in skills[:8]]
    if len(skills) > 8:
        rows.append(f"… and {len(skills) - 8} more")
    return rows


def _prompt_lines() -> list[str]:
    try:
        from .soul import load_soul
        soul = (load_soul() or "").strip()
    except Exception:
        soul = ""
    return soul.splitlines()[:10] if soul else ["(default operator prompt)"]


def _guard_lines() -> list[str]:
    try:
        from .config import load_config
        cfg = load_config()
    except Exception:
        cfg = {}
    brain = cfg.get("provider") or "deterministic"
    if cfg.get("model"):
        brain += f" · {cfg['model']}"
    return [
        f"agent    {cfg.get('agent_name') or 'zeroday'}",
        f"brain    {brain}",
        "scope    target host only (+ --scope file)",
        "guard    standard (PENTEST_GUARD to change)",
    ]


class Deck(App):
    """The zeroday operations deck."""

    CSS = THEME_CSS
    TITLE = "zeroday"
    BINDINGS = [
        Binding("ctrl+c", "quit", "quit", show=False),
        Binding("ctrl+l", "clear_chat", "clear", show=False),
    ]

    def __init__(self):
        super().__init__()
        self.target: str | None = None
        self.state = "idle"
        self.hunts_done = 0
        self._scheduler = Scheduler(on_event=self._sched_event)
        self._sched_thread: threading.Thread | None = None
        self._chat_llm = None  # built lazily from the env the CLI bridged
        self._last_status = ""  # repaint the status line only on real change

    # ------------------------------------------------------------ layout

    def compose(self) -> ComposeResult:
        with VerticalScroll(id="transcript"):
            yield Static(self._banner_text(), id="banner", markup=True)
            yield BannerSection("tools", "Tools", _tool_lines(), open=True)
            yield BannerSection("skills", "Skills", _skill_lines())
            yield BannerSection("prompt", "System Prompt", _prompt_lines())
            yield BannerSection("guard", "Guard & Scope", _guard_lines())
            yield Static(f"[{TEXT}]{WELCOME}[/]", id="welcome",
                         classes="chat-row", markup=True)
        yield Static("", id="statusline", markup=True)
        with Horizontal(id="composer-wrap"):
            yield Static("❯", id="prompt-glyph")
            yield Input(placeholder='Try "hunt http://target"', id="composer")

    @staticmethod
    def _banner_text() -> str:
        return "\n".join(f"[{color}]{line}[/]"
                         for color, line in zip(LOGO_COLORS, LOGO_ART))

    def on_mount(self) -> None:
        self._paint_status()
        self._sched_thread = threading.Thread(target=self._scheduler.serve_forever,
                                              daemon=True)
        self._sched_thread.start()
        self.set_interval(5.0, self._tick)
        self.query_one("#composer", Input).focus()

    # ------------------------------------------------------------ status

    def _paint_status(self) -> None:
        brain = "deterministic"
        try:
            llm = self._llm()
            if getattr(llm, "enabled", False):
                model = getattr(llm, "model", None) or "llm"
                from .config import looks_like_secret
                if looks_like_secret(model):
                    # A key in the model field is a misconfiguration, and the
                    # status line must NEVER display credential material.
                    model = "misconfigured — run zeroday setup"
                brain = model
        except Exception:
            pass
        if self.state == "hunting":
            state = f"[{STATUS_WARN}]— hunting[/]"
        else:
            state = f"[{STATUS_GOOD}]— ready[/]"
        text = (f"{state} [{MUTED}]| {brain} | hunts {self.hunts_done} · "
                f"jobs {len(load_jobs())} | {time.strftime('%H:%M')} | "
                f"^C quit · ^L clear[/]")
        # The 5s tick must never look like the app is typing on its own:
        # repaint only when the status content actually changed (state, brain,
        # counters, or the minute rolling over).
        if text != self._last_status:
            self._last_status = text
            self.query_one("#statusline", Static).update(text)

    def _tick(self) -> None:
        self._paint_status()

    def _sched_event(self, msg: str) -> None:
        self.call_from_thread(self._say, f"[{ACCENT}]⏰[/] [{MUTED}]{msg}[/]")

    # ------------------------------------------------------------ transcript

    def _say(self, text: str) -> None:
        row = Static(Text.from_markup(text), classes="chat-row")
        t = self.query_one("#transcript", VerticalScroll)
        t.mount(row)
        t.scroll_end(animate=False)

    def action_clear_chat(self) -> None:
        for row in self.query("#transcript .chat-row"):
            row.remove()
        # The welcome line is the transcript's floor — re-add it.
        self._say(f"[{TEXT}]{WELCOME}[/]")

    # ------------------------------------------------------------ evidence

    def add_finding_rows(self, findings) -> None:
        for f in findings:
            sev = getattr(f, "severity", "info")
            color = SEV.get(sev, MUTED)
            self._say(f"  [{color}]●[/] [{color}]{sev}[/] "
                      f"[{TEXT}]{getattr(f, 'title', '?')}[/] "
                      f"[{MUTED}]{getattr(f, 'endpoint', '')}[/]")

    # ------------------------------------------------------------ input

    def on_input_submitted(self, event: Input.Submitted) -> None:
        text = event.value.strip()
        event.input.value = ""
        if not text:
            return
        self._say(f"[bold {ACCENT}]❯[/] [{TEXT}]{text}[/]")
        self._handle(text)

    def _handle(self, text: str) -> None:
        low = text.lower()
        if low in ("/quit", "quit", "exit"):
            self.exit()
            return
        if low in ("/help", "help"):
            self._say(
                f"[{ACCENT}](^_^)? Commands[/]\n"
                f"[{MUTED}]hunt <url>                  full engagement, now[/]\n"
                f"[{MUTED}]/schedule <url> every 2h   24/7 recurring watch[/]\n"
                f"[{MUTED}]/jobs /status /clear /quit[/]")
            return
        if low in ("/status", "status"):
            jobs = load_jobs()
            self._say(f"[{STATUS_GOOD}]— {self.state}[/] [{MUTED}]| target "
                      f"{self.target or '—'} | hunts {self.hunts_done} · "
                      f"jobs {len(jobs)}[/]")
            return
        if low == "/jobs":
            jobs = load_jobs()
            if not jobs:
                self._say(f"[{MUTED}]nothing scheduled.[/]")
            for j in jobs:
                self._say(f"  [{TEXT}]{j['target']}[/] [{MUTED}]· every "
                          f"{j['every_seconds'] // 60}m · last: "
                          f"{j.get('last_status', 'never')}[/]")
            return
        m = re.match(r"/schedule\s+(\S+)\s+(every\s+\S+.*)", low)
        if m:
            job = add_job(m.group(1), m.group(2))
            if job is None:
                self._say(f"[{SEV['high']}]bad interval — try 'every 30m'[/]")
            else:
                self._say(f"[{STATUS_GOOD}]scheduled[/] [{TEXT}]{job['target']}[/] "
                          f"[{MUTED}]· every {job['every_seconds'] // 60}m[/]")
            return
        target = _extract_target(text)
        if target:
            self._start_hunt(target)
            return
        self._chat(text)

    # ------------------------------------------------------------ chat

    def _llm(self):
        """The deck's CHAT brain, built lazily from the env the CLI bridged
        (apply_llm_config runs before the deck starts). 20s timeout: chat must
        fail fast — hunts build their own 60s brain in _run_hunt. Disabled
        LLM → the deterministic path answers instead; never raises."""
        if self._chat_llm is None:
            from .llm import LLM, configured_router
            llm = LLM(timeout=20.0)
            router = configured_router(llm, timeout=20.0)
            self._chat_llm = router if len(router.engines) > 1 else llm
        return self._chat_llm

    def _chat(self, text: str) -> None:
        try:
            llm = self._llm()
        except Exception:
            llm = None
        if llm is not None and getattr(llm, "enabled", False):
            self._say(f"[{MUTED}]…[/]")
            self._chat_reply(text, llm)
        else:
            self._say(
                f"[{TEXT}]I'm here.[/] [{MUTED}]No model key is configured, "
                f"so I'm in deterministic mode — say [bold]hunt http://host[/] "
                f"to start a hunt, run [bold]zeroday setup[/] to give me a "
                f"brain, or /help for commands.[/]")

    @work(thread=True)
    def _chat_reply(self, text: str, llm) -> None:
        try:
            reply = llm.complete(
                "You are zeroday, an autonomous pentest agent's operations deck. "
                "Reply briefly and plainly. If the user names a target or asks to "
                "hunt, scan, or attack, tell them to say: hunt <url>.",
                text, temperature=0.3, max_tokens=300)
            reason = getattr(llm, "last_error", None) or "no response"
        except Exception as e:  # defensive: chat must never kill the deck
            reply = None
            reason = f"{type(e).__name__}: {e}"
        if reply:
            self.call_from_thread(self._say, f"[{TEXT}]{reply}[/]")
            return
        # Failure text comes from transport errors (URL + status, no auth
        # headers) — redact key-shaped substrings anyway before printing.
        reason = re.sub(r"(?:sk|pk|ghp|xox[baprs])[-_][A-Za-z0-9_\-]{4,}",
                        "sk-…", str(reason))[:140]
        self.call_from_thread(
            self._say,
            f"[{MUTED}](brain unreachable: {reason} — check provider/model/key "
            f"with [bold]zeroday setup[/]; deterministic mode still hunts fine)[/]")

    # ------------------------------------------------------------ hunting

    def _start_hunt(self, target: str) -> None:
        if self.state != "idle":
            self._say(f"[{SEV['high']}]a hunt is already running[/]")
            return
        self.target = target
        self.state = "hunting"
        self._paint_status()
        self._say(f"[{MUTED}]▸ hunt ·[/] [{TEXT}]{target}[/]")
        self._run_hunt(target)

    @work(thread=True)
    def _run_hunt(self, target: str) -> None:
        import contextlib
        import io

        from .agent import PentestAgent
        started = time.time()
        # The engine prints phase progress to stdout; inside the deck that
        # corrupts the Textual screen. Capture it and post it as transcript
        # rows instead — same information, no display bleed.
        buf = io.StringIO()
        try:
            # Hunts get their own full-timeout brain (60s) — the chat brain is
            # deliberately fast-failing (20s) and never shared with a hunt.
            from .llm import LLM, configured_router
            llm = LLM()
            router = configured_router(llm)
            if len(router.engines) > 1:
                llm = router
            with contextlib.redirect_stdout(buf):
                agent = PentestAgent(target, out_dir="./reports/deck", llm=llm)
                result = agent.run()
            findings = result.get("findings", [])
            n = len(findings)
            conf = sum(1 for f in findings
                       if getattr(f, "confidence", "") == "confirmed")
            dur = time.time() - started
            progress = [ln for ln in buf.getvalue().splitlines() if ln.strip()]
            if progress:
                self.call_from_thread(
                    self._say,
                    "\n".join(f"[{MUTED}]{ln}[/]" for ln in progress[-12:]))
            self.call_from_thread(self.add_finding_rows, findings)
            self.call_from_thread(
                self._say,
                f"[{STATUS_GOOD}]— done[/] [{MUTED}]| {n} findings, "
                f"{conf} confirmed, {dur:.0f}s | reports in ./reports/deck/[/]")
        except Exception as e:
            self.call_from_thread(
                self._say,
                f"[{SEV['critical']}]✖ hunt failed[/] "
                f"[{MUTED}]{type(e).__name__}: {e}[/]")
        finally:
            self.hunts_done += 1
            self.state = "idle"
            self.call_from_thread(self._paint_status)


def main() -> None:  # pragma: no cover - entry point
    Deck().run()
