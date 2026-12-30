"""Regression tests: `zeroday setup` alias, deck target extraction, and
terminal-escape sanitization of target-controlled CLI output."""

from __future__ import annotations

from types import SimpleNamespace


def test_setup_alias_calls_wizard_and_returns_zero(monkeypatch):
    import zeroday.config as config
    from zeroday import cli

    calls = []
    monkeypatch.setattr(config, "run_first_run_wizard",
                        lambda: calls.append(True) or {})
    assert cli._main_impl(["setup"]) == 0
    assert calls == [True]


def test_setup_alias_does_not_fall_through_to_argparse(monkeypatch):
    import zeroday.config as config
    from zeroday import cli

    monkeypatch.setattr(config, "run_first_run_wizard", lambda: {})
    monkeypatch.setattr(cli, "build_parser",
                        lambda: (_ for _ in ()).throw(AssertionError(
                            "setup must not reach argparse")))
    assert cli._main_impl(["setup"]) == 0


# --------------------------------------------------------------------------
# Deck target extraction
# --------------------------------------------------------------------------

from zeroday import tui  # noqa: E402


def test_extract_target_bare_url():
    assert tui._extract_target("https://example.com") == "https://example.com"


def test_extract_target_bare_host_gets_scheme():
    assert tui._extract_target("127.0.0.1:3000") == "http://127.0.0.1:3000"
    assert tui._extract_target("localhost:3000") == "http://localhost:3000"
    assert tui._extract_target("example.com") == "http://example.com"


def test_extract_target_single_word_is_chatter_not_a_host():
    # The "hey" bug: a lone word must never become http://hey + a hunt.
    assert tui._extract_target("hey") is None
    assert tui._extract_target("hello") is None
    assert tui._extract_target("sup") is None


def test_extract_target_hunt_command():
    assert tui._extract_target("hunt https://example.com") == \
        "https://example.com"
    assert tui._extract_target("scan http://host:8080/a?b=1") == \
        "http://host:8080/a?b=1"


def test_extract_target_strips_trailing_backtick():
    assert tui._extract_target("hunt `https://target`") == "https://target"


def test_extract_target_url_wrapper_rejected():
    # A pasted wrapper with no hunt verb must never auto-start a hunt.
    assert tui._extract_target("@url:`https://microsoft.com`") is None
    assert tui._extract_target("@url:https://microsoft.com") is None


def test_extract_target_idle_chatter_rejected():
    assert tui._extract_target("saw https://example.com in the logs") is None
    assert tui._extract_target("hello there") is None
    assert tui._extract_target("") is None


def test_extract_target_invalid_url_rejected():
    assert tui._extract_target("hunt no-url-here") is None
    assert tui._extract_target("hunt http://") is None


# --------------------------------------------------------------------------
# Deck input handling: extraction drives hunts, wrappers stay idle
# --------------------------------------------------------------------------

def _deck(monkeypatch):
    deck = tui.Deck()
    said, hunts = [], []
    monkeypatch.setattr(deck, "_say", lambda text: said.append(text))
    monkeypatch.setattr(deck, "_start_hunt",
                        lambda target: hunts.append(target))
    monkeypatch.setattr(tui.Deck, "_llm", lambda self: None)  # no brain in tests
    return deck, said, hunts


def test_handle_starts_hunt_on_command(monkeypatch):
    deck, _, hunts = _deck(monkeypatch)
    deck._handle("hunt https://example.com")
    assert hunts == ["https://example.com"]


def test_handle_ignores_url_wrapper(monkeypatch):
    deck, said, hunts = _deck(monkeypatch)
    deck._handle("@url:`https://microsoft.com`")
    assert hunts == []
    assert said and "hunt http://host" in said[-1]


# --------------------------------------------------------------------------
# Terminal-escape sanitization of printed findings
# --------------------------------------------------------------------------

def _finding(**kw):
    base = dict(severity="high", title="t", endpoint="http://t",
                confidence="confirmed", tags=[])
    base.update(kw)
    return SimpleNamespace(**base)


def test_print_web_results_strips_esc_bytes(capsys):
    from zeroday import cli

    evil = _finding(
        title="pwned\x1b[2J\x1b[H injected\x07",
        endpoint="http://t.example/\x1b[31m",
        confidence="confirmed\x1b]8;;http://evil\x07")
    cli._print_web_results({"findings": [evil], "info": {}})
    out = capsys.readouterr().out
    assert "\x1b" not in out and "\x07" not in out
    assert "pwned" in out and "injected" in out


def test_print_web_results_sanitizes_chains_and_research(capsys):
    from zeroday import cli

    chain = _finding(title="A\x1b[2J — composed", tags=["chain-composition"])
    info = {"research": {"notes": [{"trigger": "cve\x1b[31m-lookup"}]}}
    cli._print_web_results({"findings": [chain], "info": info})
    out = capsys.readouterr().out
    assert "\x1b" not in out
    assert "cve-lookup" in out
