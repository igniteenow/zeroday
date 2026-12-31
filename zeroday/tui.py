"""zeroday deck — Chat · Activity · composer. The screen `zeroday` opens.

Layout (Hermes-pattern palette, three visible areas):

* **Header** — one line: ``zeroday · provider · model · state``.
* **Chat** — the scrollable transcript (center). Turns are labeled
  ``You`` / ``Assistant``; the user's message appears immediately and the
  reply streams into a single assistant turn. Hunt findings arrive as
  severity-dotted rows.
* **Activity** — a tree (Textual ``Tree``) beside Chat on wide terminals,
  toggled with Tab on narrow ones. One expandable entry per submitted
  message; each child row is an observable step with a state (Queued,
  Running, Waiting, Completed, Failed, Skipped, Cancelled), elapsed time,
  and a short result. Driven by REAL events: chat steps track the actual
  request lifecycle; hunt steps are emitted by ``PentestAgent._phase`` via
  the ``on_event`` hook. Reasoning text, keys and payloads are never shown.
* **Composer** — bordered multiline box pinned to the bottom, focused on
  launch. Enter sends, Ctrl+J inserts a newline; the footer shows the
  shortcuts plus the current activity. A failed request restores the draft.

Hunts run in worker threads with stdout captured into the transcript (no
screen bleed); the 24/7 scheduler lives in a daemon thread. Ctrl+C quits,
Ctrl+L clears the chat, Tab toggles the Activity tree.
"""

from __future__ import annotations

import re
import threading
import time
from urllib.parse import urlsplit

from rich.markdown import Markdown as RichMarkdown
from rich.markup import escape as _escape_markup
from rich.style import Style
from rich.text import Text
from textual import work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, VerticalScroll
from textual.widgets import Static, Tree

from .assistant import ChatController, HandlerResult
from .chat import ChatBox, _actionable
from .scheduler import Scheduler, add_job, load_jobs
from .tui_theme import (ACCENT, MUTED, PRIMARY, SEV, STATUS_CRIT,
                        STATUS_GOOD, STATUS_WARN, TEXT)

THEME_CSS = """
Screen { background: #101014; color: #FFF8DC; }
#header { height: 1; background: #1a1a2e; padding: 0 1; }
#main { height: 1fr; }
#transcript { padding: 1 2 0 2; width: 1fr; }
#activity { width: 56; border-left: solid #3a3a55; padding: 0 1; }
.turn-label { height: 1; }
.turn { height: auto; padding: 0 0 1 0; }
.sys-row { height: auto; }
#composer-wrap { height: 6; padding: 0 1; }
#composer { height: 5; border: solid #CD7F32; background: #101014; }
#footer { height: 1; background: #1a1a2e; padding: 0 1; }
"""

# Step-state presentation: icon + color, one accent family, loud colors only
# for failed/critical (color discipline).
_STEP_STYLE = {
    "queued": ("○", MUTED),
    "running": ("▸", ACCENT),
    "waiting": ("⏳", PRIMARY),
    "completed": ("✓", STATUS_GOOD),
    "failed": ("✗", STATUS_CRIT),
    "skipped": ("↷", MUTED),
    "cancelled": ("⊘", MUTED),
}

WELCOME = ("How can I help you? Talk to me — or say **hunt http://target** "
           "to start an engagement. (/help for commands)")

# --------------------------------------------------------------------------- #
# Target extraction (chat messages must never auto-hunt)
# --------------------------------------------------------------------------- #

_TARGET_RE = re.compile(r"https?://[^\s'\"`<>]+", re.IGNORECASE)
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


def _safe_text(markup: str) -> Text:
    """Parse intentional deck markup into a Text, with a render-safe guard.

    Dynamic data (engine output like ``[pivot] wave 2``, exception text,
    user paths) can contain bracket sequences that markup parsing turns into
    spans named after unknown styles — Rich then raises MissingStyle at
    render and kills the screen. Parse first, then validate every span's
    style; any unknown style rebuilds the row as plain literal text. The app
    keeps running; only the fancy styling of that one row is lost.
    """
    try:
        text = Text.from_markup(markup)
    except Exception:
        return Text(str(markup))
    for span in text.spans:
        try:
            Style.parse(str(span.style))
        except Exception:
            # Literal fallback keeps ALL information (tags shown as text);
            # call sites escape dynamic data with _esc so this stays rare.
            return Text(str(markup))
    return text


def _esc(value: object) -> str:
    """Escape dynamic data before it is interpolated into deck markup."""
    return _escape_markup(str(value))


class _StepReporter:
    """Handler-facing activity reporter: begin() opens a running step,
    end() closes it with a state and a short result."""

    def __init__(self, deck: "Deck", turn) -> None:
        self._deck = deck
        self._turn = turn

    def begin(self, name: str):
        node = self._deck._a_step(self._turn, name)
        self._deck._a_set(node, "running")
        return node

    def end(self, node, state: str, result: str | None = None) -> None:
        self._deck._a_set(node, state, result)


class Deck(App):
    """The zeroday operations deck: Chat + Activity + composer."""

    CSS = THEME_CSS
    TITLE = "zeroday"
    BINDINGS = [
        Binding("ctrl+c", "quit", "quit", show=False),
        Binding("ctrl+l", "clear_chat", "clear", show=False),
        Binding("ctrl+s", "settings", "settings", show=False),
        Binding("tab", "toggle_activity", "activity", show=False),
    ]

    def __init__(self):
        super().__init__()
        self.target: str | None = None
        self.state = "idle"
        self.hunts_done = 0
        self._scheduler = Scheduler(on_event=self._sched_event)
        self._sched_thread: threading.Thread | None = None
        self._chat_llm = None          # fast chat brain (20s); hunts build 60s
        self._ctl = ChatController()   # the one chat entry point
        self._pending_turn = None      # tree refs for a paused ask-file request
        self._busy = False
        self._turn_n = 0
        self._activity_open = False    # Tab override on narrow terminals
        self._wide = True
        self._last_footer = ""
        self._hunt_steps: dict[int, object] = {}  # turn node id -> live step node

    # ------------------------------------------------------------ layout

    def compose(self) -> ComposeResult:
        yield Static(id="header", markup=True)
        with Horizontal(id="main"):
            with VerticalScroll(id="transcript"):
                pass
            yield Tree("Activity", id="activity")
        with Container(id="composer-wrap"):
            yield ChatBox()
        yield Static(id="footer", markup=True)

    def on_mount(self) -> None:
        tree = self.query_one("#activity", Tree)
        tree.show_root = True
        tree.root.expand()
        self._paint_header()
        self._paint_footer()
        self._add_turn("assistant", WELCOME)
        self._apply_activity_visibility()
        self._sched_thread = threading.Thread(target=self._scheduler.serve_forever,
                                              daemon=True)
        self._sched_thread.start()
        self.set_interval(1.0, self._tick)
        self.query_one("#composer", ChatBox).focus()

    # ------------------------------------------------------------ header/footer

    def _brain_label(self) -> str:
        try:
            llm = self._llm()
            if getattr(llm, "enabled", False):
                model = getattr(llm, "model", None) or "llm"
                from .config import looks_like_secret
                if looks_like_secret(model):
                    model = "misconfigured — run zeroday setup"
                provider = getattr(llm, "provider", "") or ""
                return f"{provider} · {model}".strip(" ·")
        except Exception:
            pass
        return "deterministic"

    def _paint_header(self) -> None:
        state = f"[{STATUS_WARN}]hunting[/]" if self.state == "hunting" \
            else f"[{STATUS_GOOD}]ready[/]"
        self.query_one("#header", Static).update(
            f"[bold {PRIMARY}]zeroday[/] [{MUTED}]·[/] [{TEXT}]{self._brain_label()}[/] "
            f"[{MUTED}]·[/] {state}")

    def _current_activity(self) -> str:
        """The newest live step, e.g. '▸ Waiting for model · 3s'."""
        latest = None
        for node in self._walk_steps():
            d = node.data or {}
            if d.get("state") in ("running", "waiting"):
                latest = (d, node)
        if not latest:
            return ""
        d = latest[0]
        icon, _color = _STEP_STYLE.get(d["state"], ("", MUTED))
        elapsed = ""
        if d.get("started") is not None:
            elapsed = f" · {(d.get('ended') or time.monotonic()) - d['started']:.0f}s"
        return f"{icon} {d.get('name', '?')}{elapsed}"

    def _paint_footer(self) -> None:
        activity = self._current_activity()
        text = (f"[{MUTED}]Enter send · Ctrl+J newline · ^S settings · "
                f"Tab activity · ^C quit · ^L clear[/]")
        if activity:
            text += f"  [{ACCENT}]{activity}[/]"
        if text != self._last_footer:
            self._last_footer = text
            self.query_one("#footer", Static).update(text)

    def _tick(self) -> None:
        # Keep elapsed timers moving on live steps even when no event arrives.
        for node in self._walk_steps():
            d = node.data or {}
            if d.get("state") in ("running", "waiting"):
                self._render_step(node)
        self._paint_footer()

    # ------------------------------------------------------------ activity tree

    def _walk_steps(self):
        try:
            tree = self.query_one("#activity", Tree)
        except Exception:
            return
        def rec(node):
            for child in node.children:
                yield child
                yield from rec(child)
        yield from rec(tree.root)

    def _render_step(self, node) -> None:
        d = node.data or {}
        icon, color = _STEP_STYLE.get(d.get("state", "queued"), ("○", MUTED))
        elapsed = ""
        if d.get("started") is not None:
            end = d.get("ended") or time.monotonic()
            elapsed = f" · {end - d['started']:.0f}s"
        result = f" · {d['result']}" if d.get("result") else ""
        node.set_label(Text(f"{icon} {d.get('name', '?')} — {d.get('state', 'queued')}"
                            f"{elapsed}{result}", style=color))

    # -- marshaled API (safe from worker threads and unmounted unit tests) -- #

    def _a_begin(self, title: str, anchor=None):
        """One expandable tree entry per submitted message; newest opens,
        earlier turns stay available (collapsed) for review."""
        def impl():
            try:
                tree = self.query_one("#activity", Tree)
            except Exception:
                return None
            for child in tree.root.children:
                child.collapse()
            # Text(): tree string labels are parsed as markup by Textual —
            # user text ("items[0]") must stay literal.
            node = tree.root.add(Text(title), data={"_turn": True,
                                                    "anchor": anchor},
                                 expand=True)
            return node
        if threading.current_thread() is threading.main_thread():
            return impl()
        return self.call_from_thread(impl)

    def _a_step(self, parent, name: str):
        if parent is None:
            return None

        def impl():
            anchor = (parent.data or {}).get("anchor")
            node = parent.add_leaf(
                Text(name),  # literal — engine/user text is never markup
                data={"name": name, "state": "queued", "started": None,
                      "ended": None, "result": "", "anchor": anchor})
            self._render_step(node)
            return node
        if threading.current_thread() is threading.main_thread():
            return impl()
        return self.call_from_thread(impl)

    def _a_set(self, node, state: str, result: str | None = None) -> None:
        if node is None:
            return

        def impl():
            d = node.data
            now = time.monotonic()
            if state in ("running", "waiting") and d.get("started") is None:
                d["started"] = now
            if state in ("completed", "failed", "skipped", "cancelled"):
                d["ended"] = now
            d["state"] = state
            if result is not None:
                d["result"] = result
            self._render_step(node)
            self._paint_footer()
        if threading.current_thread() is threading.main_thread():
            impl()
        else:
            self.call_from_thread(impl)

    def on_tree_node_selected(self, event: Tree.NodeSelected) -> None:
        """Selecting a completed/failed entry jumps to its chat turn."""
        anchor = (event.node.data or {}).get("anchor")
        if anchor is not None:
            try:
                anchor.scroll_visible(animate=False)
            except Exception:
                pass

    def _apply_activity_visibility(self) -> None:
        try:
            panel = self.query_one("#activity", Tree)
        except Exception:
            return
        panel.display = self._wide or self._activity_open

    def on_resize(self, event) -> None:
        self._wide = event.size.width >= 100
        self._apply_activity_visibility()

    def action_toggle_activity(self) -> None:
        self._activity_open = not self._activity_open
        self._apply_activity_visibility()

    # ------------------------------------------------------------ transcript

    def _transcript(self) -> VerticalScroll | None:
        try:
            return self.query_one("#transcript", VerticalScroll)
        except Exception:
            return None

    def _say(self, text: str) -> None:
        """Muted system row (hunt start/finish, scheduler events, errors).

        Render-safe: unknown markup in dynamic content degrades the row to
        plain text instead of crashing the screen (see _safe_text).
        """
        t = self._transcript()
        if t is None:
            return
        t.mount(Static(_safe_text(text), classes="sys-row"))
        t.scroll_end(animate=False)

    def _add_turn(self, role: str, text: str = "") -> Static | None:
        """Mount a labeled You/Assistant turn; returns the body widget.

        The body's ``_raw`` attribute always holds the plain text (tests and
        copy support never unparse rendered markdown). Returns None when the
        DOM isn't mounted (unit tests drive _handle directly).
        """
        t = self._transcript()
        if t is None:
            return None
        self._turn_n += 1
        if role == "user":
            label = Static(f"[bold {PRIMARY}]You[/]", classes="turn-label",
                           markup=True)
            body = Static(Text(text), classes="turn")
        else:
            label = Static(f"[bold {ACCENT}]Assistant[/]", classes="turn-label",
                           markup=True)
            body = Static(RichMarkdown(text or "…"), classes="turn")
        body._raw = text  # type: ignore[attr-defined]
        t.mount(label, body)
        t.scroll_end(animate=False)
        return body

    def _update_turn(self, body, text: str) -> None:
        if body is None:  # unmounted unit-test path
            self._say(text)
            return
        body._raw = text
        body.update(RichMarkdown(text or "…"))
        t = self._transcript()
        if t is not None:
            t.scroll_end(animate=False)

    def _fail_turn(self, body, draft: str, msg: str) -> None:
        """Brief explanation in Chat; the draft goes back into the composer."""
        if body is None:
            self._say(f"[{STATUS_CRIT}]⚠ {msg}[/]")
            return
        body._raw = f"⚠ {msg}"
        body.update(Text(f"⚠ {msg}", style=STATUS_CRIT))
        box = self.query_one("#composer", ChatBox)
        box.text = draft
        box.focus()
        t = self._transcript()
        if t is not None:
            t.scroll_end(animate=False)

    def action_clear_chat(self) -> None:
        t = self._transcript()
        if t is None:
            return
        for cls in (".turn", ".turn-label", ".sys-row"):
            for row in t.query(cls):
                row.remove()
        self._add_turn("assistant", WELCOME)

    # ------------------------------------------------------------ evidence

    def add_finding_rows(self, findings) -> None:
        for f in findings:
            sev = getattr(f, "severity", "info")
            color = SEV.get(sev, MUTED)
            self._say(f"  [{color}]●[/] [{color}]{_esc(sev)}[/] "
                      f"[{TEXT}]{_esc(getattr(f, 'title', '?'))}[/] "
                      f"[{MUTED}]{_esc(getattr(f, 'endpoint', ''))}[/]")

    # ------------------------------------------------------------ input

    def on_chat_box_submitted(self, event: ChatBox.Submitted) -> None:
        text = event.box.text.strip()
        if not text:
            return
        if self._busy:
            return  # draft stays in the box; current turn finishes first
        self._add_turn("user", text)       # the user sees it immediately
        event.box.text = ""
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
                f"[{MUTED}]check this config ...       local config rules check[/]\n"
                f"[{MUTED}]summarize this report ...   findings recap from a report[/]\n"
                f"[{MUTED}]/demo /demo-fail           local activity demo (no network)[/]\n"
                f"[{MUTED}]/schedule <url> every 2h   24/7 recurring watch[/]\n"
                f"[{MUTED}]/jobs /status /clear /quit[/]")
            return
        if low in ("/status", "status"):
            jobs = load_jobs()
            self._say(f"[{STATUS_GOOD}]— {self.state}[/] [{MUTED}]| target "
                      f"{_esc(self.target or '—')} | hunts {self.hunts_done} · "
                      f"jobs {len(jobs)}[/]")
            return
        if low == "/jobs":
            jobs = load_jobs()
            if not jobs:
                self._say(f"[{MUTED}]nothing scheduled.[/]")
            for j in jobs:
                self._say(f"  [{TEXT}]{_esc(j['target'])}[/] [{MUTED}]· every "
                          f"{j['every_seconds'] // 60}m · last: "
                          f"{_esc(j.get('last_status', 'never'))}[/]")
            return
        m = re.match(r"/schedule\s+(\S+)\s+(every\s+\S+.*)", low)
        if m:
            job = add_job(m.group(1), m.group(2))
            if job is None:
                self._say(f"[{SEV['high']}]bad interval — try 'every 30m'[/]")
            else:
                self._say(f"[{STATUS_GOOD}]scheduled[/] [{TEXT}]{_esc(job['target'])}[/] "
                          f"[{MUTED}]· every {job['every_seconds'] // 60}m[/]")
            return
        if low == "/demo":
            self._run_demo(fail=False)
            return
        if low == "/demo-fail":
            self._run_demo(fail=True)
            return
        if low in ("/settings", "settings"):
            self.action_settings()
            return
        target = _extract_target(text)
        if target:
            self._start_hunt(target)
            return
        self._assistant(text)

    # ------------------------------------------------------------ assistant

    def _assistant(self, text: str) -> None:
        """The single chat entry point: registered local handlers first,
        ordinary conversation to the model. A pending ask-file request
        resumes here when the user supplies the file in a later turn."""
        routed = self._ctl.route(text)
        if routed.kind == "chat":
            if self._pending_turn is not None:
                self._a_set(self._pending_turn["wait_step"], "cancelled",
                            "user moved on")
                self._pending_turn = None
            self._chat(text)
            return
        body = self._add_turn("assistant")
        if routed.kind == "ask_file":
            if self._pending_turn is None:
                turn = self._a_begin(
                    f"{routed.handler.label} — waiting for file", anchor=body)
                s1 = self._a_step(turn, "Message received")
                self._a_set(s1, "completed", "shown in Chat")
                wait = self._a_step(turn, "Waiting for file")
                self._a_set(wait, "waiting", "asked in Chat")
                self._pending_turn = {"turn": turn, "wait_step": wait}
            self._update_turn(body, routed.message)
            return
        # routed.kind == "handler"
        turn = None
        if routed.resumed and self._pending_turn is not None:
            turn = self._pending_turn["turn"]
            self._a_set(self._pending_turn["wait_step"], "completed",
                        "file supplied")
            if turn is not None and isinstance(turn.data, dict):
                turn.data["anchor"] = body
            self._pending_turn = None
        self._run_handler(routed, turn, body)

    def _run_handler(self, routed, turn, body) -> None:
        """Run a registered local handler, mirroring its real steps into the
        Activity tree and its real result into Chat."""
        handler = routed.handler
        if turn is None:
            turn = self._a_begin(handler.label, anchor=body)
            s1 = self._a_step(turn, "Message received")
            self._a_set(s1, "completed", "shown in Chat")
        rep = _StepReporter(self, turn)
        try:
            result = handler.run(routed.args, rep)
        except Exception as e:  # a checker crash surfaces; it never kills the deck
            result = HandlerResult(
                False, f"⚠ The check crashed: {type(e).__name__}: {e}",
                "crashed")
        done = self._a_step(turn, "Result ready")
        self._a_set(done, "completed" if result.ok else "failed",
                    result.result or None)
        self._update_turn(body, result.chat)
        self._ctl.note_result(handler, routed.args)

    # ------------------------------------------------------------ chat

    def _llm(self):
        """The deck's CHAT brain (20s timeout: chat fails fast). Hunts build
        their own 60s brain in _run_hunt. Disabled LLM → deterministic path."""
        if self._chat_llm is None:
            from .llm import LLM, configured_router
            llm = LLM(timeout=20.0)
            router = configured_router(llm, timeout=20.0)
            self._chat_llm = router if len(router.engines) > 1 else llm
        return self._chat_llm

    def _try_brain(self):
        try:
            return self._llm()
        except Exception:
            return None

    def _chat(self, text: str) -> None:
        body = self._add_turn("assistant")
        turn = self._a_begin(f"Chat: {text[:38]}", anchor=body)
        s1 = self._a_step(turn, "Message received")
        self._a_set(s1, "completed", "shown in Chat")
        brain = self._try_brain()
        if brain is None or not getattr(brain, "enabled", False):
            # A real decision was made to skip the model: say so, don't fake it.
            s2 = self._a_step(turn, "Waiting for model")
            self._a_set(s2, "skipped", "no API key configured")
            s3 = self._a_step(turn, "Receiving reply")
            self._a_set(s3, "skipped", "no brain")
            s4 = self._a_step(turn, "Reply complete")
            self._a_set(s4, "completed", "deterministic answer")
            self._update_turn(
                body,
                "I'm here. No model key is configured, so I'm in deterministic "
                "mode — say **hunt http://host** to start a hunt, run "
                "`zeroday setup` to give me a brain, or /help for commands.")
            return
        s2 = self._a_step(turn, "Waiting for model")
        self._a_set(s2, "waiting")
        self._busy = True
        self._reply(text, body, turn, s2)

    @work(thread=True)
    def _reply(self, text: str, body, turn, waiting_step) -> None:
        brain = self._try_brain()
        try:
            messages = [
                {"role": "system", "content":
                 "You are zeroday, an autonomous pentest agent's deck. Reply "
                 "briefly and plainly; fenced code blocks for code. If the user "
                 "names a target or asks to hunt/scan/attack, tell them to say: "
                 "hunt <url>."},
                {"role": "user", "content": text},
            ]
            parts: list[str] = []
            recv_step = None
            for delta in brain.stream_chat(messages, temperature=0.3,
                                           max_tokens=800):
                if recv_step is None:
                    # First text actually arrived — not before.
                    self._a_set(waiting_step, "completed")
                    recv_step = self._a_step(turn, "Receiving reply")
                    self._a_set(recv_step, "running")
                parts.append(delta)
                self.call_from_thread(self._update_turn, body, "".join(parts))
            final = "".join(parts).strip()
            stream_error = getattr(brain, "last_error", None)
            if final and stream_error:
                # Stream disconnected after returning text: keep the partial
                # reply, label it honestly, mark the step failed.
                final += ("\n\n⚠ *incomplete — the stream disconnected "
                          "partway; your message is preserved, send again to "
                          "retry*")
                self._a_set(recv_step, "failed", "stream disconnected")
                skipped = self._a_step(turn, "Reply complete")
                self._a_set(skipped, "skipped", "stream incomplete")
                self.call_from_thread(self._update_turn, body, final)
            elif final:
                if recv_step is not None:
                    self._a_set(recv_step, "completed", f"{len(final)} chars")
                done = self._a_step(turn, "Reply complete")
                self._a_set(done, "completed")
                self.call_from_thread(self._update_turn, body, final)
            else:
                reason = _actionable(getattr(brain, "last_error", None))
                # The step that was actually pending when it failed.
                if recv_step is not None:
                    self._a_set(recv_step, "failed", _short_reason(brain))
                else:
                    self._a_set(waiting_step, "failed", _short_reason(brain))
                skipped = self._a_step(turn, "Reply complete")
                self._a_set(skipped, "skipped", "aborted after failure")
                self.call_from_thread(self._fail_turn, body, text, reason)
        except Exception as e:  # defensive: a chat failure never kills the deck
            self._a_set(waiting_step, "failed", f"{type(e).__name__}")
            self.call_from_thread(self._fail_turn, body, text,
                                  _actionable(f"{type(e).__name__}: {e}"))
        finally:
            self.call_from_thread(self._set_idle)

    def _set_idle(self) -> None:
        self._busy = False
        self._paint_header()
        try:
            self.query_one("#composer", ChatBox).focus()
        except Exception:
            pass

    # ------------------------------------------------------------ demo task

    def _run_demo(self, fail: bool) -> None:
        """Local multi-step demo (no network, no tools) so the activity tree
        can be watched working. /demo-fail fails at Working on purpose."""
        self._say(f"[{MUTED}]▸ demo task (local, no network)[/]")
        turn = self._a_begin("Demo task", anchor=None)
        self._busy = True
        self._demo_worker(turn, fail)

    @work(thread=True)
    def _demo_worker(self, turn, fail: bool) -> None:
        steps = [("Task received", 0.1, "accepted"),
                 ("Planning", 0.4, "3 sub-steps"),
                 ("Working", 0.6, ""),
                 ("Verifying", 0.3, "checks green")]
        remaining: list[str] = []
        for i, (name, dur, res) in enumerate(steps):
            node = self._a_step(turn, name)
            self._a_set(node, "running")
            time.sleep(dur)
            if fail and name == "Working":
                self._a_set(node, "failed", "simulated failure (demo)")
                remaining = [s for s, _d, _r in steps[i + 1:]]
                for name2 in remaining:
                    node2 = self._a_step(turn, name2)
                    self._a_set(node2, "skipped", "aborted after failure")
                self.call_from_thread(
                    self._say,
                    f"[{STATUS_CRIT}]✖ demo failed at Working[/] "
                    f"[{MUTED}]— simulated failure; detail in Activity[/]")
                self.call_from_thread(self._set_idle)
                return
            self._a_set(node, "completed", res or None)
        self.call_from_thread(
            self._say, f"[{STATUS_GOOD}]✓ demo complete[/]")
        self.call_from_thread(self._set_idle)

    # ------------------------------------------------------------ hunting

    def _start_hunt(self, target: str) -> None:
        if self.state != "idle":
            self._say(f"[{SEV['high']}]a hunt is already running[/]")
            return
        self.target = target
        self.state = "hunting"
        self._paint_header()
        self._say(f"[{MUTED}]▸ hunt ·[/] [{TEXT}]{_esc(target)}[/]")
        turn = self._a_begin(f"Hunt {target}", anchor=None)
        self._busy = True
        self._run_hunt(target, turn)

    def _hunt_event(self, turn, key: str, label: str) -> None:
        """Main-thread handler for real engine phase events."""
        if turn is None:
            return
        current = self._hunt_steps.get(id(turn))
        if current is not None and (current.data or {}).get("phase_key") == key:
            return  # same phase continuing (e.g. pivot waves)
        if current is not None:
            self._step_finish(current, "completed")
        node = self._a_step(turn, label)
        if node is not None:
            node.data["phase_key"] = key
            self._hunt_steps[id(turn)] = node
            self._a_set(node, "running")

    def _step_finish(self, node, state, result=None) -> None:
        self._a_set(node, state, result)

    @work(thread=True)
    def _run_hunt(self, target: str, turn) -> None:
        import contextlib
        import io

        from .agent import PentestAgent
        started = time.time()
        # The engine prints phase progress to stdout; inside the deck that
        # corrupts the Textual screen. Capture it and post it as transcript
        # rows instead — same information, no display bleed.
        buf = io.StringIO()
        try:
            from .llm import LLM, configured_router
            llm = LLM()
            router = configured_router(llm)
            if len(router.engines) > 1:
                llm = router

            def _on_event(key, label):
                self.call_from_thread(self._hunt_event, turn, key, label)

            with contextlib.redirect_stdout(buf):
                agent = PentestAgent(target, out_dir="./reports/deck", llm=llm,
                                     on_event=_on_event)
                result = agent.run()
            findings = result.get("findings", [])
            n = len(findings)
            conf = sum(1 for f in findings
                       if getattr(f, "confidence", "") == "confirmed")
            dur = time.time() - started
            current = self._hunt_steps.pop(id(turn), None)
            if current is not None:
                self._a_set(current, "completed")
            done = self._a_step(turn, "Hunt complete")
            self._a_set(done, "completed",
                        f"{n} findings · {conf} confirmed · {dur:.0f}s")
            progress = [ln for ln in buf.getvalue().splitlines() if ln.strip()]
            if progress:
                self.call_from_thread(
                    self._say,
                    "\n".join(f"[{MUTED}]{_esc(ln)}[/]" for ln in progress[-12:]))
            self.call_from_thread(self.add_finding_rows, findings)
            self.call_from_thread(
                self._say,
                f"[{STATUS_GOOD}]— done[/] [{MUTED}]| {n} findings, "
                f"{conf} confirmed, {dur:.0f}s | reports in ./reports/deck/[/]")
        except Exception as e:
            current = self._hunt_steps.pop(id(turn), None)
            if current is not None:
                self._a_set(current, "failed", type(e).__name__)
            self.call_from_thread(
                self._say,
                f"[{STATUS_CRIT}]✖ hunt failed[/] "
                f"[{MUTED}]{_esc(type(e).__name__ + ': ' + str(e))}[/]")
        finally:
            self.hunts_done += 1
            self.state = "idle"
            self.call_from_thread(self._set_idle)

    # ------------------------------------------------------------ scheduler

    def _sched_event(self, msg: str) -> None:
        self.call_from_thread(self._say,
                              f"[{ACCENT}]⏰[/] [{MUTED}]{_esc(msg)}[/]")

    # ------------------------------------------------------------ settings

    def action_settings(self) -> None:
        try:
            from .settings import SettingsScreen
        except Exception as e:
            self._say(f"[{STATUS_CRIT}]settings unavailable: {e}[/]")
            return
        self.push_screen(SettingsScreen(), self._settings_closed)

    def _settings_closed(self, result) -> None:
        if not result:
            return
        # Next message uses the new profile; in-flight work keeps its brain.
        self._chat_llm = None
        self._paint_header()
        where = {"keyring": "OS credential store",
                 "session": "this session only (no OS keyring)",
                 "keyless": "keyless local server"}.get(
                     result.get("key_ref"), "saved")
        self._say(f"[{STATUS_GOOD}]✓ settings saved[/] "
                  f"[{MUTED}]— {_esc(result.get('provider', ''))} · "
                  f"{_esc(result.get('model', ''))} active · key: {where}[/]")


def _short_reason(brain) -> str:
    reason = getattr(brain, "last_error", None) or "no response"
    reason = re.sub(r"(?:sk|pk|ghp|xox[baprs])[-_][A-Za-z0-9_\-]{4,}",
                    "sk-…", str(reason))
    m = re.search(r"(\d{3})", reason)
    return m.group(1) if m else reason[:40]


def main() -> None:  # pragma: no cover - entry point
    try:
        Deck().run()
    finally:
        # Belt and braces: if the driver ever dies hard, restore terminal
        # modes so the shell doesn't keep emitting SGR mouse reports
        # ([<35;46;51M …) or hide the cursor after we exit.
        import sys as _sys
        _sys.stdout.write("\x1b[?1006l\x1b[?1003l\x1b[?1002l\x1b[?1000l"
                          "\x1b[?25h")
        _sys.stdout.flush()
