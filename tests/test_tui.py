"""Deck UI proofs: three areas (Chat / Activity / composer), streaming chat,
activity-tree state semantics, failure handling, narrow-terminal Tab toggle.

Headless (Textual Pilot), no network: brains are fakes streaming canned
chunks; hunts are never started here.
"""

from __future__ import annotations

import pytest

from zeroday import tui

pytest.importorskip("textual", reason="TUI needs textual")


class FakeBrain:
    def __init__(self, chunks=None, enabled=True, last_error=None,
                 delay: float = 0.0):
        self.provider = "deepseek"
        self.model = "deepseek-chat"
        self.enabled = enabled
        self.config_warnings: list[str] = []
        self._chunks = list(chunks or [])
        self.last_error = last_error
        self.calls = 0
        self._delay = delay

    def stream_chat(self, messages, **kw):
        self.calls += 1
        if self._delay:
            import time as _t
            _t.sleep(self._delay)
        yield from self._chunks


def _run(coro):
    import asyncio
    return asyncio.run(coro)


async def _pump(pilot, rounds=60):
    import asyncio
    for _ in range(rounds):
        await pilot.pause()
        await asyncio.sleep(0.02)


def _text(app) -> str:
    parts = []
    for w in app.query("#transcript Static"):
        raw = getattr(w, "_raw", None)
        parts.append(raw if raw is not None else str(w.render()))
    return "\n".join(parts)


def _tree_text(app) -> str:
    from textual.widgets import Tree
    tree = app.query_one("#activity", Tree)
    labels = []

    def rec(node):
        labels.append(str(node.label))
        for c in node.children:
            rec(c)
    rec(tree.root)
    return "\n".join(labels)


def _turn_nodes(app):
    from textual.widgets import Tree
    tree = app.query_one("#activity", Tree)
    return [n for n in tree.root.children if (n.data or {}).get("_turn")]


# ---------------------------------------------------------------------------
# 1. Boot: three areas visible, composer focused
# ---------------------------------------------------------------------------

def test_deck_boots_three_areas_focused():
    from zeroday.tui import Deck

    async def go():
        app = Deck()
        async with app.run_test(size=(120, 32)) as pilot:
            await pilot.pause()
            header = str(app.query_one("#header").render())
            assert "zeroday" in header and "ready" in header
            assert "███████" not in _text(app)        # no giant banner
            assert "▾ Tools" not in _text(app)          # no raw tool listing
            assert "How can I help you" in _text(app)   # opens into conversation
            activity = app.query_one("#activity")
            assert activity.display                     # wide: tree beside chat
            assert app.focused is app.query_one("#composer")
            footer = str(app.query_one("#footer").render())
            assert "Enter send" in footer and "Ctrl+J" in footer
            assert "Tab activity" in footer and "^C quit" in footer
    _run(go())


# ---------------------------------------------------------------------------
# 2. Chat: message shown immediately, reply streams, tree tracks real states
# ---------------------------------------------------------------------------

def test_chat_streams_and_activity_completes():
    from zeroday.tui import Deck

    async def go():
        app = Deck()
        monkey_brain = FakeBrain(chunks=["Hey", "!"])
        app._chat_llm = monkey_brain
        async with app.run_test(size=(120, 32)) as pilot:
            await pilot.pause()
            box = app.query_one("#composer")
            box.text = "Hey!"
            await pilot.press("enter")
            # The user's message is visible BEFORE the reply finishes.
            await pilot.pause()
            assert "Hey!" in _text(app)
            await _pump(pilot)
            text = _text(app)
            assert "You" in text and "Assistant" in text
            assert "Hey!" in text
            tree = _tree_text(app)
            assert "Chat: Hey!" in tree
            assert "Message received — completed" in tree
            assert "Waiting for model — completed" in tree
            assert "Receiving reply — completed" in tree
            assert "Reply complete — completed" in tree
            assert monkey_brain.calls == 1
            assert app._busy is False
    _run(go())


def test_chat_401_failure_states_and_draft():
    from zeroday.tui import Deck

    key = "sk-" + "a1" * 18
    brain = FakeBrain(chunks=[], last_error=(
        f"HTTPError: 401 Client Error: Unauthorized key={key}"))

    async def go():
        app = Deck()
        app._chat_llm = brain
        async with app.run_test(size=(120, 32)) as pilot:
            await pilot.pause()
            box = app.query_one("#composer")
            box.text = "Hey!"
            await pilot.press("enter")
            await _pump(pilot)
            text = _text(app)
            tree = _tree_text(app)
            # Chat: brief, readable, actionable — and no key material.
            assert "401" in text and "API key" in text
            assert key not in text and key not in tree
            # Activity: the pending step failed; later steps are NOT complete.
            assert "Waiting for model — failed" in tree
            assert "Reply complete — skipped" in tree
            assert "Receiving reply — completed" not in tree
            assert box.text == "Hey!"          # the draft survives
            assert brain.calls == 1            # no automatic retry on 401
            assert app._busy is False
    _run(go())


def test_no_brain_marks_model_steps_skipped():
    """Skipped is shown only for a real decision: no key configured."""
    from zeroday.tui import Deck

    async def go():
        app = Deck()
        app._chat_llm = FakeBrain(enabled=False)
        async with app.run_test(size=(120, 32)) as pilot:
            await pilot.pause()
            box = app.query_one("#composer")
            box.text = "hey"
            await pilot.press("enter")
            await _pump(pilot)
            tree = _tree_text(app)
            assert "Waiting for model — skipped" in tree
            assert "no API key configured" in tree
            assert "I'm here" in _text(app)
    _run(go())


# ---------------------------------------------------------------------------
# 3. Local demo task: multiple steps updating independently + failure
# ---------------------------------------------------------------------------

def test_demo_task_steps_complete_in_order():
    from zeroday.tui import Deck

    async def go():
        app = Deck()
        async with app.run_test(size=(120, 32)) as pilot:
            await pilot.pause()
            box = app.query_one("#composer")
            box.text = "/demo"
            await pilot.press("enter")
            await _pump(pilot, rounds=120)   # demo sleeps ~1.4s total
            tree = _tree_text(app)
            assert "Demo task" in tree
            assert "Task received — completed" in tree
            assert "Planning — completed" in tree
            assert "Working — completed" in tree
            assert "Verifying — completed" in tree
            assert "✓ demo complete" in _text(app)
    _run(go())


def test_demo_failure_marks_failed_step_and_skips_rest():
    from zeroday.tui import Deck

    async def go():
        app = Deck()
        async with app.run_test(size=(120, 32)) as pilot:
            await pilot.pause()
            box = app.query_one("#composer")
            box.text = "/demo-fail"
            await pilot.press("enter")
            await _pump(pilot, rounds=120)
            tree = _tree_text(app)
            assert "Working — failed" in tree
            assert "simulated failure" in tree
            assert "Verifying — skipped" in tree
            assert "Verifying — completed" not in tree
            text = _text(app)
            assert "✖ demo failed at Working" in text
    _run(go())


# ---------------------------------------------------------------------------
# 4. Narrow terminal: activity hidden, status in footer, Tab opens the tree
# ---------------------------------------------------------------------------

def test_narrow_terminal_hides_activity_tab_toggles():
    from zeroday.tui import Deck

    async def go():
        app = Deck()
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            activity = app.query_one("#activity")
            assert not activity.display
            app.action_toggle_activity()
            await pilot.pause()
            assert activity.display
            app.action_toggle_activity()
            await pilot.pause()
            assert not activity.display
    _run(go())


def test_draft_survives_while_busy():
    from zeroday.tui import Deck

    async def go():
        app = Deck()
        app._chat_llm = FakeBrain(chunks=["slow answer"], delay=0.4)
        async with app.run_test(size=(120, 32)) as pilot:
            await pilot.pause()
            box = app.query_one("#composer")
            box.text = "first"
            await pilot.press("enter")
            await pilot.pause()
            assert app._busy is True
            box.text = "second draft\nwith newline"
            await pilot.press("enter")          # ignored while busy
            await pilot.pause()
            assert box.text == "second draft\nwith newline"  # draft intact
            await _pump(pilot)
            assert app._busy is False
            assert "slow answer" in _text(app)
    _run(go())


def test_tree_entry_links_to_chat_turn():
    from types import SimpleNamespace

    from zeroday.tui import Deck

    async def go():
        app = Deck()
        app._chat_llm = FakeBrain(chunks=["hi"])
        async with app.run_test(size=(120, 32)) as pilot:
            await pilot.pause()
            box = app.query_one("#composer")
            box.text = "hello"
            await pilot.press("enter")
            await _pump(pilot)
            turns = _turn_nodes(app)
            assert len(turns) == 1
            anchor = turns[0].data.get("anchor")
            assert anchor is not None
            # Selecting the entry jumps to the chat turn without error.
            app.on_tree_node_selected(SimpleNamespace(node=turns[0]))
            # Step nodes inherit the same anchor.
            child = turns[0].children[0]
            assert (child.data or {}).get("anchor") is anchor
    _run(go())


def test_ctrl_c_is_the_quit_binding():
    keys = {b.key: b.action for b in tui.Deck.BINDINGS}
    assert keys.get("ctrl+c") == "quit"
    assert "ctrl+q" not in keys
    assert keys.get("tab") == "toggle_activity"
