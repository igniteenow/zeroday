"""zeroday OPERATIONS DECK — the chat-driven terminal interface.

Design language follows the modern agent-TUI contract (Hermes/OpenClaw):
a slim one-line header, a transcript-centric chat where hunts and findings
arrive as clean rows, an unboxed composer with a single prompt glyph, and a
dim footer strip. No boxes-as-decoration; severity is the only loud color.

  header      zeroday · state · target (one line, right-aligned badge)
  transcript  the conversation + hunt progress + finding rows
  evidence    slim column of confirmed findings (severity dot + title)
  composer    ❯ input
  footer      agent stats · keys (dim, one line)

Cross-platform via Textual. Hunts run in worker threads; the scheduler
thread fires 24/7 jobs while the deck is open. A dead hunt never freezes
the deck.
"""

from __future__ import annotations

import re
import threading
import time
from urllib.parse import urlsplit

from textual import work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal
from textual.widgets import DataTable, Input, RichLog, Static

from .scheduler import Scheduler, add_job, load_jobs

# A URL stops at whitespace, quotes and backticks (chat wrappers use them).
_TARGET_RE = re.compile(r"https?://[^\s'\"`<>]+", re.IGNORECASE)
# A bare host[:port][/path] typed on its own line is a target too.
_HOST_RE = re.compile(r"^[a-z0-9.-]+(?::\d+)?(?:/\S*)?$", re.IGNORECASE)
_HUNT_VERBS = ("hunt", "scan", "start", "attack")
# Wrapping characters around a pasted target, plus trailing punctuation.
_STRIP = "`\"' \t"
_TRAIL = ".,;:!?)]}"


def _extract_target(text: str) -> str | None:
    """Pull a hunt target out of a deck message, or ``None``.

    A target is only taken from (a) a hunt/scan/start/attack command or
    (b) a message that is *nothing but* a bare URL or host — pasted wrappers
    like ``@url:`https://target``` never start a hunt. Backticks, quotes and
    trailing punctuation are stripped, and the result must survive urlsplit
    with a scheme and netloc.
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
        if _TARGET_RE.fullmatch(bare) or _HOST_RE.fullmatch(bare):
            candidate = bare
    if not candidate:
        return None
    candidate = candidate.strip(_STRIP).rstrip(_TRAIL)
    if not candidate.startswith(("http://", "https://")):
        candidate = "http://" + candidate
    try:
        split = urlsplit(candidate)
    except ValueError:
        return None
    if not split.netloc:
        return None
    return candidate

# Muted phosphor theme: one accent green, everything else gray steps.
# Red/orange/yellow are reserved for finding severities ONLY.
THEME_CSS = """
Screen { background: #0b0e0b; color: #b8c4b8; }
#header { height: 1; background: #101610; padding: 0 1; }
#chatlog { padding: 0 1; }
#finding-table { width: 46; padding: 0 1; background: #0d120d;
                 border-left: solid #1c2b1c; }
#composer-wrap { height: 3; padding: 0 1; }
#composer { border: none; background: #101610; }
#footer { height: 1; background: #101610; color: #4a5a4a; padding: 0 1; }
DataTable > .datatable--header { text-style: bold; color: #6f8f6f; }
"""

_SEV_DOT = {"critical": "[bold red]●[/]", "high": "[dark_orange]●[/]",
            "medium": "[yellow]●[/]", "low": "[#5f87ff]●[/]",
            "info": "[#4a5a4a]●[/]"}
_SEV_STYLE = {"critical": "bold red", "high": "dark_orange",
              "medium": "yellow", "low": "#5f87ff", "info": "#4a5a4a"}


class Deck(App):
    """The zeroday operations deck."""

    CSS = THEME_CSS
    TITLE = "zeroday"
    BINDINGS = [
        Binding("ctrl+q", "quit", "quit", show=False),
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

    # ------------------------------------------------------------ layout

    def compose(self) -> ComposeResult:
        yield Static(id="header")
        with Horizontal():
            yield RichLog(id="chatlog", markup=True, wrap=True)
            yield DataTable(id="finding-table")
        with Container(id="composer-wrap"):
            yield Input(placeholder="hunt http://target · /schedule <url> every 2h · /help",
                        id="composer")
        yield Static(id="footer")

    def on_mount(self) -> None:
        self._paint_header()
        self._paint_footer()
        table = self.query_one("#finding-table", DataTable)
        table.add_columns("", "confirmed evidence")
        table.cursor_type = "row"
        table.show_header = True
        self._say("[#4a5a4a]zeroday · autonomous offensive security[/]")
        self._say("[#b8c4b8]How can I help you?[/] [#4a5a4a]talk to me — and "
                  "when you're ready: [bold]hunt http://host[/] · "
                  "[bold]/schedule <url> every 2h[/] · /help[/]")
        self._sched_thread = threading.Thread(target=self._scheduler.serve_forever,
                                              daemon=True)
        self._sched_thread.start()
        self.set_interval(5.0, self._tick)
        self.query_one("#composer", Input).focus()

    # ------------------------------------------------------------ chrome

    def _paint_header(self) -> None:
        tgt = self.target or "—"
        state_style = {"idle": "#6f8f6f", "hunting": "dark_orange"}.get(
            self.state, "#6f8f6f")
        self.query_one("#header", Static).update(
            f"[bold #33ff66]zeroday[/] [#4a5a4a]·[/] [{state_style}]{self.state}[/] "
            f"[#4a5a4a]·[/] [#6f8f6f]{tgt}[/]")

    def _paint_footer(self) -> None:
        clock = time.strftime("%H:%M")
        self.query_one("#footer", Static).update(
            f" hunts {self.hunts_done} · jobs {len(load_jobs())} · {clock} · "
            "^Q quit · ^L clear")

    def _tick(self) -> None:
        self._paint_header()
        self._paint_footer()

    def _sched_event(self, msg: str) -> None:
        self.call_from_thread(self._say, f"[dark_orange]⏰[/] [#6f8f6f]{msg}[/]")

    def _say(self, text: str) -> None:
        self.query_one("#chatlog", RichLog).write(text)

    def action_clear_chat(self) -> None:
        self.query_one("#chatlog", RichLog).clear()

    # ------------------------------------------------------------ evidence

    def add_finding_rows(self, findings) -> None:
        table = self.query_one("#finding-table", DataTable)
        for f in findings:
            sev = getattr(f, "severity", "info")
            dot = _SEV_DOT.get(sev, _SEV_DOT["info"])
            title = getattr(f, "title", "?")[:40]
            table.add_row(dot, title)
            self._say(f"  {dot} [{_SEV_STYLE.get(sev, '')}]{sev}[/] "
                      f"[#b8c4b8]{getattr(f, 'title', '?')}[/] "
                      f"[#4a5a4a]{getattr(f, 'endpoint', '')}[/]")

    # ------------------------------------------------------------ input

    def on_input_submitted(self, event: Input.Submitted) -> None:
        text = event.value.strip()
        event.input.value = ""
        if not text:
            return
        self._say(f"[bold #33ff66]❯[/] [#e8f0e8]{text}[/]")
        self._handle(text)

    def _handle(self, text: str) -> None:
        low = text.lower()
        if low in ("/quit", "quit", "exit"):
            self.exit()
            return
        if low in ("/help", "help"):
            self._say(
                "[#6f8f6f]hunt <url>                  full engagement, now[/]\n"
                "[#6f8f6f]/schedule <url> every 2h   24/7 recurring watch[/]\n"
                "[#6f8f6f]/jobs /status /clear /quit[/]")
            return
        if low in ("/status", "status"):
            jobs = load_jobs()
            self._say(f"[#6f8f6f]{self.state}[/] · target "
                      f"[#6f8f6f]{self.target or '—'}[/] · hunts "
                      f"{self.hunts_done} · jobs {len(jobs)}")
            return
        if low == "/jobs":
            jobs = load_jobs()
            if not jobs:
                self._say("[#4a5a4a]nothing scheduled.[/]")
            for j in jobs:
                self._say(f"  [#6f8f6f]{j['target']}[/] · every "
                          f"{j['every_seconds'] // 60}m · last: "
                          f"{j.get('last_status', 'never')}")
            return
        m = re.match(r"/schedule\s+(\S+)\s+(every\s+\S+.*)", low)
        if m:
            job = add_job(m.group(1), m.group(2))
            if job is None:
                self._say("[red]bad interval — try 'every 30m'[/]")
            else:
                self._say(f"[#33ff66]scheduled[/] [#6f8f6f]{job['target']}[/] "
                          f"· every {job['every_seconds'] // 60}m")
            return
        target = _extract_target(text)
        if target:
            self._start_hunt(target)
            return
        self._chat(text)

    # ------------------------------------------------------------ chat

    def _llm(self):
        """The deck's chat brain, built lazily from the env the CLI bridged
        (apply_llm_config runs before the deck starts). Disabled LLM → None-ish
        deterministic path; never raises."""
        if self._chat_llm is None:
            from .llm import LLM, configured_router
            llm = LLM()
            router = configured_router(llm)
            self._chat_llm = router if len(router.engines) > 1 else llm
        return self._chat_llm

    def _chat(self, text: str) -> None:
        try:
            llm = self._llm()
        except Exception:
            llm = None
        if llm is not None and getattr(llm, "enabled", False):
            self._say("[#4a5a4a]…[/]")
            self._chat_reply(text, llm)
        else:
            self._say(
                "[#b8c4b8]I'm listening.[/] [#4a5a4a]No model key is configured, "
                "so I'm in deterministic mode — say [bold]hunt http://host[/] to "
                "start an engagement, run [bold]zeroday setup[/] to give me a "
                "brain, or /help for commands.[/]")

    @work(thread=True)
    def _chat_reply(self, text: str, llm) -> None:
        reply = llm.complete(
            "You are zeroday, an autonomous pentest agent's operations deck. "
            "Reply briefly and plainly. If the user names a target or asks to "
            "hunt, scan, or attack, tell them to say: hunt <url>.",
            text, temperature=0.3, max_tokens=300)
        self.call_from_thread(
            self._say,
            f"[#b8c4b8]{reply or '(no reply — brain unreachable; deterministic mode still hunts fine)'}[/]")

    # ------------------------------------------------------------ hunting

    def _start_hunt(self, target: str) -> None:
        if self.state != "idle":
            self._say("[dark_orange]a hunt is already running[/]")
            return
        self.target = target
        self.state = "hunting"
        self._paint_header()
        self._say(f"[#4a5a4a]▸ hunt ·[/] [#6f8f6f]{target}[/]")
        self._run_hunt(target)

    @work(thread=True)
    def _run_hunt(self, target: str) -> None:
        from .agent import PentestAgent
        from .llm import LLM, configured_router
        started = time.time()
        try:
            # The CLI bridges the wizard's brain into the env before the deck
            # starts (apply_llm_config); LLM() reads that env and stays
            # disabled when no key exists, so deterministic mode is untouched.
            llm = LLM()
            router = configured_router(llm)
            if len(router.engines) > 1:
                llm = router
            agent = PentestAgent(target, out_dir="./reports/deck", llm=llm)
            result = agent.run()
            findings = result.get("findings", [])
            n = len(findings)
            conf = sum(1 for f in findings
                       if getattr(f, "confidence", "") == "confirmed")
            dur = time.time() - started
            self.call_from_thread(self.add_finding_rows, findings)
            self.call_from_thread(
                self._say,
                f"[#33ff66]✔ hunt complete[/] [#4a5a4a]·[/] {n} findings, "
                f"{conf} confirmed, {dur:.0f}s "
                f"[#4a5a4a]· reports in ./reports/deck/[/]")
        except Exception as e:
            self.call_from_thread(
                self._say, f"[red]✖ hunt failed[/] [#6f8f6f]{type(e).__name__}: {e}[/]")
        finally:
            self.hunts_done += 1
            self.state = "idle"
            self.call_from_thread(self._paint_header)
            self.call_from_thread(self._paint_footer)


def main() -> None:  # pragma: no cover - entry point
    Deck().run()
