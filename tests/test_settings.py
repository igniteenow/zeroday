"""Settings screen, profile store, secret handling, failure taxonomy,
partial-stream recovery, and subprocess prompt containment."""

from __future__ import annotations

import json

import pytest

pytest.importorskip("textual", reason="settings UI needs textual")

from zeroday import config as config_mod


@pytest.fixture
def tmp_config(tmp_path, monkeypatch):
    monkeypatch.setattr(config_mod, "CONFIG_DIR", tmp_path)
    monkeypatch.setattr(config_mod, "CONFIG_PATH", tmp_path / "config.json")
    return tmp_path / "config.json"


# ---------------------------------------------------------------------------
# Profiles + secrets (config layer)
# ---------------------------------------------------------------------------

def test_save_profile_persists_without_secret_and_activates(tmp_config, monkeypatch):
    monkeypatch.setattr(config_mod, "_keyring_ok", lambda: False)
    monkeypatch.delenv("PENTEST_LLM_DEEPSEEK_API_KEY", raising=False)
    profile = config_mod.save_profile("deepseek", "deepseek-chat", "",
                                      key="sk-test" + "0" * 20)
    assert profile["key_ref"] == "session"          # no keyring → session-only
    on_disk = json.loads(tmp_config.read_text())
    assert on_disk["provider"] == "deepseek"
    assert on_disk["model"] == "deepseek-chat"
    assert "sk-test" not in tmp_config.read_text()  # secret never in the file
    assert on_disk["profiles"]["deepseek"]["model"] == "deepseek-chat"
    # session env holds the key; load_secret resolves it
    import os
    assert os.environ.get("PENTEST_LLM_DEEPSEEK_API_KEY") == "sk-test" + "0" * 20
    assert config_mod.load_secret("deepseek") == "sk-test" + "0" * 20


def test_keyring_path_stores_and_scrubs(tmp_config, monkeypatch):
    import sys
    import types
    store: dict = {}

    fake = types.ModuleType("keyring")
    fake.set_password = lambda svc, user, pw: store.__setitem__((svc, user), pw)
    fake.get_password = lambda svc, user: store.get((svc, user))
    fake.get_keyring = lambda: object()
    monkeypatch.setitem(sys.modules, "keyring", fake)
    monkeypatch.setattr(config_mod, "_keyring_ok", lambda: True)

    profile = config_mod.save_profile("kimi", "kimi-k3", "", key="sk-kk" + "1" * 20)
    assert profile["key_ref"] == "keyring"
    assert store[("zeroday", "kimi-api-key")] == "sk-kk" + "1" * 20
    on_disk = tmp_config.read_text()
    assert "sk-kk" not in on_disk                # scrubbed from the file
    monkeypatch.delenv("PENTEST_LLM_KIMI_API_KEY", raising=False)
    monkeypatch.delenv("MOONSHOT_API_KEY", raising=False)
    monkeypatch.delenv("KIMI_API_KEY", raising=False)
    assert config_mod.load_secret("kimi") == "sk-kk" + "1" * 20


def test_legacy_plaintext_migrates_to_keyring(tmp_config, monkeypatch):
    import sys
    import types
    store: dict = {}
    fake = types.ModuleType("keyring")
    fake.set_password = lambda svc, user, pw: store.__setitem__((svc, user), pw)
    fake.get_password = lambda svc, user: store.get((svc, user))
    monkeypatch.setitem(sys.modules, "keyring", fake)
    monkeypatch.setattr(config_mod, "_keyring_ok", lambda: True)

    tmp_config.write_text(json.dumps({
        "version": 2, "provider": "deepseek", "model": "deepseek-chat",
        "api_key": "sk-legacy" + "9" * 18}), encoding="utf-8")
    monkeypatch.delenv("PENTEST_LLM_API_KEY", raising=False)
    monkeypatch.delenv("PENTEST_LLM_DEEPSEEK_API_KEY", raising=False)
    config_mod.apply_llm_config(config_mod.load_config())
    assert store.get(("zeroday", "deepseek-api-key")) == "sk-legacy" + "9" * 18
    assert "sk-legacy" not in tmp_config.read_text()


def test_activate_env_overrides(monkeypatch):
    monkeypatch.setenv("PENTEST_LLM_MODEL", "old-model")
    config_mod.activate_env("kimi", "kimi-k3", "https://api.moonshot.ai/v1",
                            "sk-abc" + "2" * 18)
    import os
    assert os.environ["PENTEST_LLM_PROVIDER"] == "kimi"
    assert os.environ["PENTEST_LLM_MODEL"] == "kimi-k3"
    assert os.environ["PENTEST_LLM_KIMI_API_KEY"] == "sk-abc" + "2" * 18


# ---------------------------------------------------------------------------
# Failure taxonomy
# ---------------------------------------------------------------------------

def test_actionable_distinguishes_failures():
    from zeroday.chat import _actionable
    assert "401" in _actionable("HTTPError: 401 Unauthorized")
    assert "404" in _actionable("HTTPError: 404 Not Found")
    assert "429" in _actionable("HTTPError: 429 Too Many Requests")
    assert "timed out" in _actionable("ReadTimeout: timed out")
    assert "can't reach" in _actionable("ConnectionError: connection refused")
    assert "unavailable to this account" in _actionable(
        "HTTPError: 400 model not found")
    key = "sk-" + "f4" * 18
    assert key not in _actionable(f"401 key={key}")     # always redacted
    assert "deepseek · deepseek-chat" in _actionable(
        "HTTPError: 401", provider="deepseek", model="deepseek-chat")


# ---------------------------------------------------------------------------
# Settings UI
# ---------------------------------------------------------------------------

def _run(coro):
    import asyncio
    return asyncio.run(coro)


async def _pump(pilot, rounds=40):
    import asyncio
    for _ in range(rounds):
        await pilot.pause()
        await asyncio.sleep(0.02)


def test_settings_opens_prefilled_and_cancels(tmp_config):
    from zeroday.settings import SettingsScreen
    from zeroday.tui import Deck

    async def go():
        app = Deck()
        async with app.run_test(size=(110, 36)) as pilot:
            await pilot.pause()
            app.action_settings()
            await _pump(pilot, 4)
            screen = app.screen
            assert isinstance(screen, SettingsScreen)
            model = screen.query_one("#model-input")
            assert model.value == "deepseek-chat"      # preset default
            key = screen.query_one("#key-input")
            assert key.password is True                # masked field
            note = str(screen.query_one("#protocol-note").render())
            assert "OpenAI-compatible" in note
            screen.query_one("#cancel-btn").press()
            await _pump(pilot, 4)
            assert not isinstance(app.screen, SettingsScreen)
            assert not tmp_config.exists()             # nothing written
    _run(go())


def test_settings_test_connection_success(tmp_config, monkeypatch):
    from zeroday import settings as settings_mod
    from zeroday.tui import Deck

    class FakeLLM:
        last_error = None
        config_warnings: list = []

        def __init__(self, **kw):
            self.kw = kw

        def complete(self, *a, **k):
            return "ok"

    monkeypatch.setattr(settings_mod, "LLM", FakeLLM)

    async def go():
        app = Deck()
        async with app.run_test(size=(110, 36)) as pilot:
            await pilot.pause()
            app.action_settings()
            await _pump(pilot, 4)
            screen = app.screen
            screen.query_one("#test-btn").press()
            await _pump(pilot)
            status = str(screen.query_one("#settings-status").render())
            assert "✓" in status and "responded" in status
            assert not tmp_config.exists()  # test never saves
    _run(go())


def test_settings_test_connection_401_keeps_active_profile(tmp_config, monkeypatch):
    from zeroday import settings as settings_mod
    from zeroday.tui import Deck

    tmp_config.write_text(json.dumps({
        "version": 2, "provider": "deepseek", "model": "deepseek-chat",
        "api_key": "", "profiles": {}}), encoding="utf-8")

    class FakeLLM:
        config_warnings: list = []

        def __init__(self, **kw):
            self.last_error = "HTTPError: 401 Client Error: Unauthorized"

        def complete(self, *a, **k):
            return None

    monkeypatch.setattr(settings_mod, "LLM", FakeLLM)

    async def go():
        app = Deck()
        async with app.run_test(size=(110, 36)) as pilot:
            await pilot.pause()
            app.action_settings()
            await _pump(pilot, 4)
            screen = app.screen
            screen.query_one("#key-input").value = "sk-wrong" + "0" * 16
            screen.query_one("#test-btn").press()
            await _pump(pilot)
            status = str(screen.query_one("#settings-status").render())
            assert "✗" in status and "401" in status
            # active profile untouched, proposed key still in the field
            assert json.loads(tmp_config.read_text())["model"] == "deepseek-chat"
            assert screen.query_one("#key-input").value == "sk-wrong" + "0" * 16
    _run(go())


def test_settings_save_activates_and_persists_across_restart(tmp_config, monkeypatch):
    monkeypatch.setattr(config_mod, "_keyring_ok", lambda: False)
    from zeroday.tui import Deck

    async def go():
        app = Deck()
        async with app.run_test(size=(110, 36)) as pilot:
            await pilot.pause()
            app.action_settings()
            await _pump(pilot, 4)
            screen = app.screen
            screen.query_one("#model-input").value = "deepseek-reasoner"
            screen.query_one("#key-input").value = "sk-new" + "5" * 16
            screen.query_one("#save-btn").press()
            await _pump(pilot, 6)
            on_disk = json.loads(tmp_config.read_text())
            assert on_disk["model"] == "deepseek-reasoner"
            assert "sk-new" not in tmp_config.read_text()
            # the deck's brain was rebuilt from the NEW profile (next message)
            assert getattr(app._chat_llm, "model", "") == "deepseek-reasoner"
            text = "\n".join(str(w.render()) for w in
                             app.query("#transcript Static"))
            assert "settings saved" in text
    try:
        _run(go())
    finally:
        import os
        for k in ("PENTEST_LLM_PROVIDER", "PENTEST_LLM_MODEL",
                  "PENTEST_LLM_BASE_URL", "PENTEST_LLM_API_KEY",
                  "PENTEST_LLM_DEEPSEEK_API_KEY"):
            os.environ.pop(k, None)
    # "restart": a fresh config read sees the active profile
    cfg = config_mod.load_config()
    assert cfg["provider"] == "deepseek" and cfg["model"] == "deepseek-reasoner"
    assert cfg["profiles"]["deepseek"]["key_ref"] == "session"


# ---------------------------------------------------------------------------
# Partial stream + prompt scrubbing
# ---------------------------------------------------------------------------

def test_partial_stream_preserved_and_labeled():
    from zeroday.tui import Deck

    class DisconnectBrain:
        provider = "deepseek"
        model = "deepseek-chat"
        enabled = True
        config_warnings: list = []

        def stream_chat(self, messages, **kw):
            yield "The answer starts"
            self.last_error = "ConnectionError: chunked read aborted"
            return

        last_error = None

    async def go():
        app = Deck()
        app._chat_llm = DisconnectBrain()
        async with app.run_test(size=(120, 32)) as pilot:
            await pilot.pause()
            box = app.query_one("#composer")
            box.text = "tell me something"
            await pilot.press("enter")
            await _pump(pilot)
            parts = []
            for w in app.query("#transcript Static"):
                raw = getattr(w, "_raw", None)
                parts.append(raw if raw is not None else str(w.render()))
            text = "\n".join(parts)
            assert "The answer starts" in text         # partial reply kept
            assert "incomplete" in text                # labeled honestly
            from textual.widgets import Tree
            labels = []

            def rec(n):
                labels.append(str(n.label))
                for c in n.children:
                    rec(c)
            rec(app.query_one("#activity", Tree).root)
            tree = "\n".join(labels)
            assert "Receiving reply — failed" in tree
            assert "Reply complete — skipped" in tree
    _run(go())


def test_sudo_prompts_scrubbed_from_subprocess_output():
    from zeroday.agent_shell import _scrub_prompts
    out = _scrub_prompts("nmap starting\n[sudo] password for kali: \ndone")
    assert "password for kali" not in out
    assert "intercepted" in out
    assert "nmap starting" in out and "done" in out


def test_subprocess_calls_have_devnull_stdin():
    """No child process may ever read the terminal."""
    import inspect

    import zeroday.agent_shell as a
    import zeroday.dorking as d
    import zeroday.recon_tools as r
    for mod in (a, d, r):
        src = inspect.getsource(mod)
        if "subprocess.run(" in src:
            assert "stdin=subprocess.DEVNULL" in src, mod.__name__
