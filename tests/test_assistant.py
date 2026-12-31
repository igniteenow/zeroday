"""Tests for the chat controller (zeroday/assistant.py) and its deck
integration: routing, pending-file resume, follow-up context, handler
validation, failure surfacing. Pure Python + headless Pilot, no network."""

from __future__ import annotations

import json

import pytest

from zeroday.assistant import (ChatController, ConfigCheckHandler,
                               ReportSummaryHandler)

pytest.importorskip("textual", reason="deck integration needs textual")


# ---------------------------------------------------------------------------
# Controller routing (pure)
# ---------------------------------------------------------------------------

def test_plain_chat_routes_to_model():
    ctl = ChatController()
    assert ctl.route("hey, how are you?").kind == "chat"


def test_config_check_with_path_routes_to_handler(tmp_path):
    f = tmp_path / "config.json"
    f.write_text("{}", encoding="utf-8")
    ctl = ChatController()
    r = ctl.route(f"can you check this local config for missing required "
                  f"settings? {f}")
    assert r.kind == "handler"
    assert r.handler.name == "config_check"
    assert r.args["path"] == str(f)


def test_config_check_without_path_asks_and_resumes(tmp_path):
    ctl = ChatController()
    r = ctl.route("can you check this local config for missing required "
                  "settings?")
    assert r.kind == "ask_file"
    assert ctl.pending is not None

    f = tmp_path / "config.json"
    f.write_text("{}", encoding="utf-8")
    r2 = ctl.route(f"use {f}")
    assert r2.kind == "handler" and r2.resumed is True
    assert r2.args["path"] == str(f)
    assert ctl.pending is None


def test_pending_survives_non_path_reply_and_cancels():
    ctl = ChatController()
    ctl.route("check this config for missing settings")
    r = ctl.route("hmm not sure")
    assert r.kind == "ask_file"                     # asked again, still pending
    assert ctl.pending is not None
    r2 = ctl.route("cancel")
    assert r2.kind == "chat" and ctl.pending is None


def test_followup_check_this_one_too(tmp_path):
    f1 = tmp_path / "a.json"
    f2 = tmp_path / "b.json"
    f1.write_text("{}", encoding="utf-8")
    f2.write_text("{}", encoding="utf-8")
    ctl = ChatController()
    r1 = ctl.route(f"check this config for missing settings: {f1}")
    assert r1.kind == "handler"
    ctl.note_result(r1.handler, r1.args)
    r2 = ctl.route(f"check this one too: {f2}")
    assert r2.kind == "handler" and r2.resumed
    assert r2.args["path"] == str(f2)
    # and with no new path, the last file is reused
    ctl.note_result(r2.handler, r2.args)
    r3 = ctl.route("check this one too")
    assert r3.kind == "handler" and r3.args["path"] == str(f2)


def test_report_summary_routes(tmp_path):
    f = tmp_path / "report.json"
    f.write_text('{"findings": []}', encoding="utf-8")
    ctl = ChatController()
    r = ctl.route(f"can you summarize this report? {f}")
    assert r.kind == "handler" and r.handler.name == "report_summary"


# ---------------------------------------------------------------------------
# The checkers themselves (existing-rules reuse)
# ---------------------------------------------------------------------------

class FakeRep:
    """Records begin/end calls the way the deck's _StepReporter would."""

    def __init__(self):
        self.events = []

    def begin(self, name):
        self.events.append(("begin", name))
        return name

    def end(self, node, state, result=None):
        self.events.append(("end", node, state, result))


def _write(tmp_path, obj):
    f = tmp_path / "config.json"
    f.write_text(json.dumps(obj), encoding="utf-8")
    return str(f)


def test_config_check_finds_missing_settings(tmp_path):
    # The exact broken shape from the user's Kali box: key in the model
    # field, /anthropic base URL, no api_key.
    path = _write(tmp_path, {
        "version": 1,
        "provider": "deepseek",
        "model": "sk-" + "a1" * 18,
        "base_url": "https://api.deepseek.com/anthropic",
        "api_key": "",
    })
    rep = FakeRep()
    res = ConfigCheckHandler().run({"path": path}, rep)
    assert res.ok
    assert "version" in res.chat and "older" in res.chat
    assert "model" in res.chat and "key-shaped" in res.chat
    assert "api_key" in res.chat and "missing" in res.chat
    assert "/anthropic" in res.chat
    assert "4 problem" in res.chat
    assert path in res.chat
    # the key-shaped value is never echoed
    assert "sk-" + "a1" * 18 not in res.chat


def test_config_check_clean_config(tmp_path):
    path = _write(tmp_path, {
        "version": 2, "provider": "deepseek", "model": "deepseek-chat",
        "base_url": "", "api_key": "sk-" + "b2" * 18,
    })
    res = ConfigCheckHandler().run({"path": path}, FakeRep())
    assert res.ok and "no problems" in res.chat


def test_config_check_missing_file_fails():
    rep = FakeRep()
    res = ConfigCheckHandler().run({"path": "/nonexistent/nope.json"}, rep)
    assert not res.ok
    assert "file not found" in res.chat
    # the failed step is Reading, and Checking never ran
    assert ("end", "Reading local config", "failed", "file not found") in rep.events
    assert not any(e[1] == "Checking required settings" and e[0] == "begin"
                   for e in rep.events)


def test_config_check_invalid_json_fails(tmp_path):
    f = tmp_path / "bad.json"
    f.write_text("{not json", encoding="utf-8")
    res = ConfigCheckHandler().run({"path": str(f)}, FakeRep())
    assert not res.ok and "isn't valid JSON" in res.chat


def test_report_summary_counts_and_ranks(tmp_path):
    f = tmp_path / "report.json"
    f.write_text(json.dumps({"findings": [
        {"severity": "low", "title": "Missing header", "endpoint": "/"},
        {"severity": "critical", "title": "SQLi", "endpoint": "/login",
         "confidence": "confirmed"},
        {"severity": "high", "title": "XSS", "endpoint": "/search"},
    ]}), encoding="utf-8")
    res = ReportSummaryHandler().run({"path": str(f)}, FakeRep())
    assert res.ok
    assert "3 findings (1 confirmed)" in res.chat
    assert "1 critical" in res.chat
    assert res.chat.index("SQLi") < res.chat.index("Missing header")  # ranked


def test_report_summary_rejects_non_report(tmp_path):
    f = tmp_path / "not-a-report.json"
    f.write_text('{"hello": "world"}', encoding="utf-8")
    res = ReportSummaryHandler().run({"path": str(f)}, FakeRep())
    assert not res.ok and "isn't a zeroday report" in res.chat


# ---------------------------------------------------------------------------
# Deck integration through the real message path
# ---------------------------------------------------------------------------

def _run(coro):
    import asyncio
    return asyncio.run(coro)


async def _pump(pilot, rounds=40):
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


def _send(box, pilot, text):
    box.text = text


def test_deck_config_check_end_to_end(tmp_path):
    from zeroday.tui import Deck

    path = _write(tmp_path, {"version": 1, "provider": "deepseek",
                             "model": "sk-" + "a1" * 18, "api_key": "",
                             "base_url": "https://api.deepseek.com/anthropic"})

    async def go():
        app = Deck()
        async with app.run_test(size=(120, 32)) as pilot:
            await pilot.pause()
            box = app.query_one("#composer")
            box.text = f"can you check this local config for missing required settings? {path}"
            await pilot.press("enter")
            await _pump(pilot)
            text = _text(app)
            assert "4 problem" in text
            assert "api_key" in text and "model" in text and "base_url" in text
            tree = _tree_text(app)
            assert "Message received — completed" in tree
            assert "Reading local config — completed" in tree
            assert "Checking required settings — completed" in tree
            assert "Result ready — completed" in tree
    _run(go())


def test_deck_ask_file_then_resume_same_entry(tmp_path):
    from zeroday.tui import Deck

    path = _write(tmp_path, {"version": 2, "provider": "deepseek",
                             "model": "deepseek-chat", "api_key": "sk-" + "c3" * 18})

    async def go():
        app = Deck()
        async with app.run_test(size=(120, 32)) as pilot:
            await pilot.pause()
            box = app.query_one("#composer")
            box.text = "can you check this local config for missing required settings?"
            await pilot.press("enter")
            await _pump(pilot)
            assert "Which file" in _text(app)
            tree = _tree_text(app)
            assert "Waiting for file — waiting" in tree
            turns_before = tree.count("waiting for file")

            # next turn supplies the file; the original request resumes
            box.text = f"use {path}"
            await pilot.press("enter")
            await _pump(pilot)
            text = _text(app)
            assert "no problems" in text
            tree = _tree_text(app)
            assert "Waiting for file — completed" in tree
            assert "Reading local config — completed" in tree
            # still ONE tree entry — the original request continued
            assert tree.count("waiting for file") == turns_before
    _run(go())


def test_deck_checker_failure_visible_in_tree_and_chat():
    from zeroday.tui import Deck

    async def go():
        app = Deck()
        async with app.run_test(size=(120, 32)) as pilot:
            await pilot.pause()
            box = app.query_one("#composer")
            box.text = ("check this local config for missing required "
                        "settings: /nonexistent/nope.json")
            await pilot.press("enter")
            await _pump(pilot)
            text = _text(app)
            tree = _tree_text(app)
            assert "file not found" in text
            assert "Reading local config — failed" in tree
            assert "Checking required settings — completed" not in tree
            assert "Result ready — failed" in tree
    _run(go())
