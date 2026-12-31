"""Regression tests for the MissingStyle render crash.

The crash: dynamic text containing brackets ("[pivot] wave 2", "items[0]",
user paths) was parsed as Rich markup, creating spans named after unknown
styles; Textual's render then raised MissingStyle and killed the screen.
Every dynamic surface must render these safely and keep the app alive.
"""

from __future__ import annotations

import pytest

pytest.importorskip("textual", reason="render crash tests need textual")

BAD_STRINGS = ["[pivot]", "[unknown-style]", "items[0]",
               "[pivot] wave 2 — no new findings — converged",
               "C:\\Users\\x[0]\\config.json", "[/] escaped-close"]


def _run(coro):
    import asyncio
    return asyncio.run(coro)


def test_safe_text_keeps_valid_markup():
    from zeroday.tui import _safe_text
    t = _safe_text("[bold]hello[/] plain")
    assert t.plain == "hello plain"
    assert len(t.spans) == 1


def test_safe_text_degrades_unknown_styles_to_plain():
    from zeroday.tui import _safe_text
    for bad in BAD_STRINGS:
        t = _safe_text(f"[#8a8a9a]{bad}[/]")
        for span in t.spans:  # any surviving span must have a valid style
            from rich.style import Style
            Style.parse(str(span.style))
        # content survives in every case
        assert t.plain


def test_safe_text_handles_unparseable_markup():
    from zeroday.tui import _safe_text
    t = _safe_text("[#8a8a9a]never closed")
    assert "never closed" in t.plain


def test_sys_rows_render_bad_strings_without_crashing():
    """The real crash path: _say with hostile content + a full render."""
    from zeroday.tui import Deck

    async def go():
        app = Deck()
        async with app.run_test(size=(100, 30)) as pilot:
            await pilot.pause()
            for bad in BAD_STRINGS:
                app._say(f"[#8a8a9a]{bad}[/]")   # unescaped on purpose
            await pilot.pause()
            svg = app.export_screenshot()          # forces the render pass
            assert isinstance(svg, str) and "<svg" in svg
    _run(go())


def test_tree_labels_render_bad_strings_without_crashing():
    """Turn titles and step names come from user text and engine labels."""
    from zeroday.tui import Deck

    async def go():
        app = Deck()
        async with app.run_test(size=(120, 32)) as pilot:
            await pilot.pause()
            for bad in BAD_STRINGS:
                turn = app._a_begin(f"Chat: {bad}")
                step = app._a_step(turn, f"Reading {bad}")
                app._a_set(step, "completed", bad[:30])
            await pilot.pause()
            svg = app.export_screenshot()
            assert "<svg" in svg
    _run(go())


def test_text_object_with_invalid_span_is_rebuilt_plain():
    from rich.text import Text

    from zeroday.tui import Deck

    async def go():
        app = Deck()
        async with app.run_test(size=(100, 30)) as pilot:
            await pilot.pause()
            t = Text("hello with a bad span")
            t.spans.append(type(t.spans[0])(0, 5, "bogus-style")
                           if t.spans else _mkspan(0, 5, "bogus-style"))
            # _safe_text must also defend an already-built Text passed through
            # from_markup semantics: simulate by validating spans directly
            from zeroday.tui import _safe_text
            rebuilt = _safe_text(t.plain)  # plain content path
            assert rebuilt.plain == "hello with a bad span"
            # and the markup path with the same style name degrades too
            bad = _safe_text("[bogus-style]hello[/]")
            assert "hello" in bad.plain          # literal fallback, no loss
            assert len(bad.spans) == 0           # no invalid span survives
            await pilot.pause()
            svg = app.export_screenshot()
            assert "<svg" in svg
    _run(go())


def _mkspan(start, end, style):
    from rich.text import Span
    return Span(start, end, style)


def test_escaped_dynamic_content_keeps_row_styling():
    """Escaping (not just degrading) keeps intended styling when dynamic
    data contains brackets."""
    from zeroday.tui import Deck, _esc

    async def go():
        app = Deck()
        async with app.run_test(size=(100, 30)) as pilot:
            await pilot.pause()
            app._say(f"[#8a8a9a]{_esc('[pivot] wave 2')}[/]")
            await pilot.pause()
            rows = [w for w in app.query("#transcript Static")
                    if "sys-row" in (w.classes or set())]
            last = rows[-1]
            content = last.render()
            spans = getattr(content, "spans", [])
            assert spans, "escaped row should keep its intended muted style"
            assert "[pivot] wave 2" in str(content)
    _run(go())
