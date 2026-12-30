"""zeroday OPERATIONS DECK — the chat-driven terminal interface.

One screen, four zones, zero ceremony:

  banner    wordmark · target · state · scheduler heartbeat
  chat      the conversation — talk to the agent ("hunt http://target")
  findings  live severity-colored table as proofs land
  composer  the input line + status

Design notes (original, not a Hermes/OpenClaw clone): phosphor-green grid on
near-black, amber for working state, red reserved for CRITICAL evidence only.
Runs on Windows Terminal / PowerShell, macOS, Linux — Textual handles the
platform differences. Every hunt runs in a worker thread; a dead hunt never
freezes the deck. Scheduled jobs (zeroday/scheduler.py) fire 24/7 while the
deck is open.
"""

from __future__ import annotations

import re
import threading
import time

from textual import work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.widgets import DataTable, Input, RichLog, Static

from .scheduler import Scheduler, add_job, load_jobs

_TARGET_RE = re.compile(r"https?://[^\s'\"]+", re.IGNORECASE)

THEME_CSS = """
Screen { background: #0a0f0a; }
#banner { height: 5; background: #0d1a0d; color: #33ff66;
          border-bottom: heavy #1f4d1f; padding: 0 2; content-align: left middle; }
#chat { border: round #1f4d1f; }
#findings { border: round #4d3a1f; width: 52; }
#composer { border: round #1f4d1f; }
#statusline { height: 1; background: #0d1a0d; color: #66ff99; }
"""

_SEV_STYLE = {"critical": "bold red", "high": "dark_orange",
              "medium": "yellow", "low": "cyan", "info": "green"}


class Deck(App):
    """The zeroday operations deck."""

    CSS = THEME_CSS
    TITLE = "zeroday · operations deck"
    BINDINGS = [
        Binding("ctrl+q", "quit", "quit"),
        Binding("ctrl+l", "clear_chat", "clear"),
    ]

    def __init__(self):
        super().__init__()
        self.target: str | None = None
        self.state = "idle"
        self.hunts_done = 0
        self._scheduler = Scheduler(on_event=self._sched_event)
        self._sched_thread: threading.Thread | None = None
        self._stop = threading.Event()

    # ------------------------------------------------------------ layout

    def compose(self) -> ComposeResult:
        yield Static(id="banner")
        with Horizontal():
            with Vertical(id="chat"):
                yield RichLog(id="chatlog", markup=True, wrap=True)
            with Vertical(id="findings"):
                yield DataTable(id="finding-table")
        yield Input(placeholder="hunt http://target · /schedule <url> every 2h · /help",
                    id="composer")
        yield Static(id="statusline")

    def on_mount(self) -> None:
        self._paint_banner()
        chat = self.query_one("#chat")
        chat.border_title = "OPERATIONS LOG"
        findings = self.query_one("#findings")
        findings.border_title = "EVIDENCE"
        comp = self.query_one("#composer")
        comp.border_title = "COMMAND"
        table = self.query_one("#finding-table", DataTable)
        table.add_columns("sev", "finding", "endpoint")
        table.cursor_type = "row"
        table.zebra_stripes = True
        self._say("zeroday online. Give me a target — `hunt http://host` — or "
                  "`/schedule <url> every 2h` for 24/7 watch. `/help` for the rest.")
        self._set_status()
        self._sched_thread = threading.Thread(target=self._scheduler.serve_forever,
                                              daemon=True)
        self._sched_thread.start()
        self.set_interval(5.0, self._tick)

    # ------------------------------------------------------------ chrome

    def _paint_banner(self) -> None:
        tgt = self.target or "no target"
        self.query_one("#banner", Static).update(
            "[bold #33ff66]███████╗ ███████╗ ██████╗   ██████╗  ██████╗  █████╗  ██╗   ██╗[/]\n"
            "[bold #33ff66]╚══███╔╝ ██╔════╝ ██╔══██╗ ██╔═══██╗ ██╔══██╗██╔══██╗ ╚██╗ ██╔╝[/]\n"
            "[bold #33ff66]  ███╔╝  █████╗   ██████╔╝ ██║   ██║ ██║  ██║███████║  ╚████╔╝ [/]\n"
            "[#1f8f4d] ███╔╝   ██╔══╝   ██╔══██╗ ██║   ██║ ██║  ██║██╔══██║   ╚██╔╝  [/]\n"
            f"[#1f8f4d]███████╗ ███████╗ ██║  ██║ ╚██████╔╝ ██████╔╝██║  ██║    ██║[/]   "
            f"[#66ff99]target[/] [#ffcc66]{tgt}[/]  [#66ff99]hunts[/] {self.hunts_done}  "
            f"[#66ff99]jobs[/] {len(load_jobs())}")

    def _set_status(self, extra: str = "") -> None:
        clock = time.strftime("%H:%M:%S")
        self.query_one("#statusline", Static).update(
            f" ● {self.state} · {clock} · ^Q quit · ^L clear {extra}")

    def _tick(self) -> None:
        self._paint_banner()
        self._set_status()

    def _sched_event(self, msg: str) -> None:
        self.call_from_thread(self._say, f"[#ffcc66]⏰ {msg}[/]")

    def _say(self, text: str) -> None:
        self.query_one("#chatlog", RichLog).write(text)

    def action_clear_chat(self) -> None:
        self.query_one("#chatlog", RichLog).clear()

    # ------------------------------------------------------------ findings

    def add_finding_rows(self, findings) -> None:
        table = self.query_one("#finding-table", DataTable)
        for f in findings:
            sev = getattr(f, "severity", "info")
            style = _SEV_STYLE.get(sev, "green")
            table.add_row(f"[{style}]{sev.upper()}[/]",
                          getattr(f, "title", "?")[:52],
                          getattr(f, "endpoint", "")[:44])

    # ------------------------------------------------------------ input

    def on_input_submitted(self, event: Input.Submitted) -> None:
        text = event.value.strip()
        event.input.value = ""
        if not text:
            return
        self._say(f"[bold #66ff99]❯ {text}[/]")
        self._handle(text)

    def _handle(self, text: str) -> None:
        low = text.lower()
        if low in ("/quit", "quit", "exit"):
            self.exit()
            return
        if low in ("/help", "help"):
            self._say(
                "[#33ff66]commands[/]\n"
                "  hunt <url>            start a full engagement now\n"
                "  /schedule <url> every 2h   24/7 recurring hunt\n"
                "  /jobs                 list scheduled hunts\n"
                "  /status               what's happening\n"
                "  /clear                clear the log\n"
                "  /quit                 leave the deck\n"
                "natural language works too: 'start hunting example.com'")
            return
        if low in ("/status", "status"):
            jobs = load_jobs()
            self._say(f"state: {self.state} · target: {self.target or '—'} · "
                      f"hunts done: {self.hunts_done} · scheduled jobs: {len(jobs)}")
            return
        if low == "/jobs":
            jobs = load_jobs()
            if not jobs:
                self._say("no scheduled hunts.")
            for j in jobs:
                self._say(f"  · {j['target']} every {j['every_seconds']//60}m "
                          f"(last: {j.get('last_status', 'never')})")
            return
        m = re.match(r"/schedule\s+(\S+)\s+(every\s+\S+.*)", low)
        if m:
            job = add_job(m.group(1), m.group(2))
            if job is None:
                self._say("[red]couldn't parse the interval — try 'every 30m'[/]")
            else:
                self._say(f"[#33ff66]scheduled[/] {job['target']} — every "
                          f"{job['every_seconds']//60}m. I'll hunt it around the clock.")
            return
        # Hunt: find a URL anywhere in the message.
        m = _TARGET_RE.search(text)
        if m and any(w in low for w in ("hunt", "start", "scan", "attack",
                                        "pentest", "go", "target")):
            self._start_hunt(m.group(0))
            return
        if m and self.state == "idle":
            self._start_hunt(m.group(0))
            return
        self._say("tell me a target (`hunt http://host`) or /help.")

    # ------------------------------------------------------------ hunting

    def _start_hunt(self, target: str) -> None:
        if self.state != "idle":
            self._say("[yellow]a hunt is already running — wait or /quit it[/]")
            return
        self.target = target
        self.state = "hunting"
        self._say(f"[bold #33ff66]▸ hunt started:[/] {target} — recon first, "
                  "then the full engine. Findings stream into the panel →")
        self._set_status()
        self._run_hunt(target)

    @work(thread=True)
    def _run_hunt(self, target: str) -> None:
        from .agent import Agent
        started = time.time()
        try:
            agent = Agent(target, out_dir="./reports/deck")
            result = agent.run()
            findings = result.get("findings", [])
            n = len(findings)
            conf = sum(1 for f in findings
                       if getattr(f, "confidence", "") == "confirmed")
            dur = time.time() - started
            self.call_from_thread(self.add_finding_rows, findings)
            self.call_from_thread(
                self._say,
                f"[bold #33ff66]✔ hunt complete[/] — {n} findings "
                f"({conf} confirmed) in {dur:.0f}s. Reports in ./reports/deck/")
        except Exception as e:
            self.call_from_thread(
                self._say, f"[red]✖ hunt failed: {type(e).__name__}: {e}[/]")
        finally:
            self.hunts_done += 1
            self.state = "idle"
            self.call_from_thread(self._set_status)


def main() -> None:  # pragma: no cover - entry point
    Deck().run()
