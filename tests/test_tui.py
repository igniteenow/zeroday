"""Deck UI proofs: Hermes-pattern banner, collapsible sections, status line,
chat behavior — headless (Textual Pilot), no network, no real hunts."""

import pytest

from zeroday import tui

pytest.importorskip("textual", reason="TUI needs textual")


def _run(coro):
    import asyncio
    return asyncio.run(coro)


def _transcript_text(app) -> str:
    return "\n".join(str(w.render()) for w in app.query("#transcript Static"))


def test_deck_instantiates_with_idle_state():
    deck = tui.Deck()
    assert deck.state == "idle"
    assert deck.target is None
    assert deck.hunts_done == 0


def test_target_regex_stops_at_backticks_and_quotes():
    m = tui._TARGET_RE.search("`https://example.com`'")
    assert m is not None
    assert m.group(0) == "https://example.com"


def test_deck_boots_with_hermes_banner_sections_and_status():
    from zeroday.tui import Deck

    async def go():
        app = Deck()
        async with app.run_test() as pilot:
            await pilot.pause()
            text = _transcript_text(app)
            # Block-letter banner with the gradient rows.
            assert "███████╗███████╗" in text
            # Hermes welcome line.
            assert "Type your message or /help for commands." in text
            # Sections: Tools open (▾), the rest collapsed (▸).
            assert "▾ Tools" in text
            assert "▸ Skills" in text
            assert "▸ System Prompt" in text
            assert "▸ Guard & Scope" in text
            # Status line: — ready | brain | hunts · jobs | clock | keys
            status_text = str(app.query_one("#statusline").render())
            assert "— ready" in status_text
            assert "hunts 0" in status_text and "^C quit" in status_text
            # Composer carries the Try-hint.
            from textual.widgets import Input
            assert app.query_one("#composer", Input).placeholder == \
                'Try "hunt http://target"'
    _run(go())


def test_banner_section_toggles_on_click():
    from zeroday.tui import Deck

    async def go():
        app = Deck()
        async with app.run_test() as pilot:
            await pilot.pause()
            section = app.query_one("#section-skills")
            assert "▸" in str(section.render())
            await pilot.click("#section-skills")
            await pilot.pause()
            assert section._open is True
            assert "▾" in str(section.render())
    _run(go())


def test_deck_chats_without_brain(monkeypatch):
    """Plain conversation gets a real reply — never a 'give me a target' bounce."""
    from zeroday.tui import Deck

    monkeypatch.setattr(Deck, "_llm", lambda self: None)  # no brain configured

    async def go():
        app = Deck()
        async with app.run_test() as pilot:
            await pilot.pause()
            inp = app.query_one("#composer")
            inp.value = "how are you"
            await pilot.press("enter")
            await pilot.pause()
            text = _transcript_text(app)
            assert "I'm here" in text
            assert "give me a target" not in text
    _run(go())


def test_status_line_never_prints_key_shaped_model(monkeypatch):
    """A key stuck in the model field must be redacted, never displayed."""
    from types import SimpleNamespace

    from zeroday.tui import Deck

    key = "sk-" + "a1" * 18
    monkeypatch.setattr(Deck, "_llm",
                        lambda self: SimpleNamespace(enabled=True, model=key))

    async def go():
        app = Deck()
        async with app.run_test() as pilot:
            await pilot.pause()
            status = str(app.query_one("#statusline").render())
            assert key not in status
            assert "misconfigured" in status
    _run(go())


def test_deck_chat_reports_the_failure_reason_and_redacts_keys(monkeypatch):
    """A failed brain must say WHY (fast) — and never leak key material."""
    from types import SimpleNamespace

    from zeroday.tui import Deck

    key = "sk-" + "a1" * 18
    brain = SimpleNamespace(
        enabled=True, model="kimi-k3",
        last_error=f"HTTPError: 404 for https://api.x/v1/chat/completions key={key}",
        complete=lambda *a, **k: None)
    monkeypatch.setattr(Deck, "_llm", lambda self: brain)

    async def go():
        import asyncio
        app = Deck()
        async with app.run_test() as pilot:
            await pilot.pause()
            inp = app.query_one("#composer")
            inp.value = "hey"
            await pilot.press("enter")
            for _ in range(20):
                await pilot.pause()
                await asyncio.sleep(0.05)
            text = _transcript_text(app)
            assert "brain unreachable: HTTPError: 404" in text
            assert "zeroday setup" in text
            assert key not in text        # key material redacted
            assert "sk-…" in text
    _run(go())


def test_ctrl_c_is_the_quit_binding():
    keys = {b.key: b.action for b in tui.Deck.BINDINGS}
    assert keys.get("ctrl+c") == "quit"
    assert "ctrl+q" not in keys


def test_ctrl_c_exits_the_deck():
    from zeroday.tui import Deck

    async def go():
        app = Deck()
        async with app.run_test() as pilot:
            await pilot.pause()
            await pilot.press("ctrl+c")
            await pilot.pause()
            assert not app.is_running
    _run(go())


def test_status_repaints_only_on_change(monkeypatch):
    """The 5s tick must be invisible — no repaint when nothing changed."""
    from textual.widgets import Static

    from zeroday.tui import Deck

    monkeypatch.setattr(Deck, "_llm", lambda self: None)

    async def go():
        app = Deck()
        async with app.run_test() as pilot:
            await pilot.pause()
            updates = []
            status = app.query_one("#statusline", Static)
            orig = status.update
            status.update = lambda content: (updates.append(content), orig(content))[1]
            app._paint_status()
            app._paint_status()
            assert updates == []          # identical status → no repaint
            app.hunts_done = 3
            app._paint_status()
            assert len(updates) == 1      # a real change repaints once
    _run(go())
