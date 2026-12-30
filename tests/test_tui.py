"""Deck + scheduler proofs: headless (Textual Pilot), no network, no real hunts."""

import pytest

from zeroday import tui
from zeroday.scheduler import (add_job, due_jobs, load_jobs, parse_interval,
                               save_jobs)

pytest.importorskip("textual", reason="TUI needs textual")


def test_parse_interval():
    assert parse_interval("every 2h") == 7200
    assert parse_interval("30m") == 1800
    assert parse_interval("1d") == 86400
    assert parse_interval("every 45 minutes") is None  # multi-word unit: refuse
    assert parse_interval("tomorrow") is None


def test_jobs_roundtrip_and_due(tmp_path):
    p = tmp_path / "jobs.json"
    job = add_job("http://t", "every 30m", path=p)
    assert job and job["every_seconds"] == 1800
    assert load_jobs(p)[0]["target"] == "http://t"
    # A never-run job (last_run=0) is immediately due.
    assert due_jobs(load_jobs(p), now=job["added"] + 60)
    # After a run, it is not due again until the interval passes.
    jobs = load_jobs(p)
    jobs[0]["last_run"] = job["added"]
    save_jobs(jobs, p)
    assert due_jobs(load_jobs(p), now=job["added"] + 1801)
    assert not due_jobs(load_jobs(p), now=job["added"] + 60)


def _run(coro):
    import asyncio
    return asyncio.run(coro)


def test_deck_instantiates_with_idle_state():
    deck = tui.Deck()
    assert deck.state == "idle"
    assert deck.target is None
    assert deck.hunts_done == 0


def test_target_regex_stops_at_backticks_and_quotes():
    m = tui._TARGET_RE.search("`https://example.com`'")
    assert m is not None
    assert m.group(0) == "https://example.com"


def test_deck_greets_and_chats_without_brain(monkeypatch):
    """The deck greets conversationally and chats back; it never bounces
    plain conversation to a 'give me a target' demand."""
    from textual.widgets import RichLog

    from zeroday.tui import Deck

    monkeypatch.setattr(Deck, "_llm", lambda self: None)  # no brain configured

    async def go():
        app = Deck()
        async with app.run_test() as pilot:
            await pilot.pause()
            log = app.query_one("#chatlog", RichLog)
            rendered = "\n".join(getattr(l, "text", str(l)) for l in log.lines)
            assert "How can I help you" in rendered
            inp = app.query_one("#composer")
            inp.value = "how are you"
            await pilot.press("enter")
            await pilot.pause()
            rendered = "\n".join(getattr(l, "text", str(l)) for l in log.lines)
            assert "I'm listening" in rendered
            assert "give me a target" not in rendered
    _run(go())


def test_deck_boots_and_help():
    from textual.widgets import RichLog

    from zeroday.tui import Deck

    async def go():
        app = Deck()
        async with app.run_test() as pilot:
            await pilot.pause()
            inp = app.query_one("#composer")
            inp.value = "/help"
            await pilot.press("enter")
            await pilot.pause()
            log = app.query_one("#chatlog", RichLog)
            rendered = "\n".join(getattr(line, "text", str(line)) for line in log.lines)
            # '/jobs' appears ONLY in the /help reply, not the welcome text.
            assert "/jobs" in rendered
    _run(go())


def test_deck_schedule_command(tmp_path, monkeypatch):
    import zeroday.tui as tui_mod
    from zeroday import scheduler as sched_mod
    monkeypatch.setattr(sched_mod, "jobs_path", lambda: tmp_path / "jobs.json")
    monkeypatch.setattr(tui_mod, "load_jobs", lambda: load_jobs(tmp_path / "jobs.json"))
    monkeypatch.setattr(tui_mod, "add_job",
                        lambda t, e: add_job(t, e, path=tmp_path / "jobs.json"))

    class _NoSched:  # the deck's scheduler thread must not race the tmp file
        def __init__(self, *a, **k):
            pass

        def serve_forever(self):
            return

    monkeypatch.setattr(tui_mod, "Scheduler", _NoSched)
    from zeroday.tui import Deck

    async def go():
        app = Deck()
        async with app.run_test() as pilot:
            await pilot.pause()
            inp = app.query_one("#composer")
            inp.value = "/schedule http://127.0.0.1:3000 every 2h"
            await pilot.press("enter")
            await pilot.pause()
            jobs = load_jobs(tmp_path / "jobs.json")
            assert jobs and jobs[0]["every_seconds"] == 7200
    _run(go())
