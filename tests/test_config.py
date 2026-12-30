"""Tests for first-run configuration (zeroday/config.py) and the CLI error guard."""

from __future__ import annotations

import json
import os

import pytest

import zeroday.config as config


@pytest.fixture
def cfg_env(tmp_path, monkeypatch):
    """Redirect the config/soul paths into a temp dir."""
    cfg = tmp_path / "config.json"
    soul = tmp_path / "SOUL.md"
    monkeypatch.setattr(config, "CONFIG_DIR", tmp_path)
    monkeypatch.setattr(config, "CONFIG_PATH", cfg)
    monkeypatch.setattr(config, "SOUL_PATH", soul)
    return tmp_path


def test_first_run_detected_only_without_config(cfg_env):
    assert config.is_first_run() is True
    config.save_config(config.load_config())
    assert config.is_first_run() is False


def test_stale_config_version_triggers_setup(cfg_env):
    """A config written by the old wizard (no API-key prompt) must re-run setup."""
    config.save_config(config.load_config())  # fresh file → current version
    assert config.needs_setup() is False
    # Simulate the pre-key-prompt wizard's config (version 1).
    config.CONFIG_PATH.write_text(
        json.dumps({"version": 1, "agent_name": "old", "provider": "kimi"}),
        encoding="utf-8")
    assert config.needs_setup() is True
    # Corrupt config must also rerun setup, never strand the user.
    config.CONFIG_PATH.write_text("{corrupt", encoding="utf-8")
    assert config.needs_setup() is True


def test_looks_like_secret():
    key = "sk-" + "a1" * 18
    assert config.looks_like_secret(key)
    assert config.looks_like_secret("sk-ant-" + "x" * 20)
    assert config.looks_like_secret("ghp_" + "b" * 30)
    assert not config.looks_like_secret("kimi-k3")
    assert not config.looks_like_secret("claude-sonnet-4-5")
    assert not config.looks_like_secret("gpt-4o-mini")
    assert not config.looks_like_secret("")


def test_key_shaped_model_field_triggers_setup(cfg_env):
    """A v2 config with the key stuck in the model field is still broken."""
    config.save_config(config.load_config())
    data = json.loads(config.CONFIG_PATH.read_text(encoding="utf-8"))
    data["provider"] = "kimi"
    data["model"] = "sk-" + "a1" * 18
    config.CONFIG_PATH.write_text(json.dumps(data), encoding="utf-8")
    assert config.needs_setup() is True


def test_wizard_salvages_key_from_model_field(cfg_env, monkeypatch):
    """The exact user scenario: key pasted into the model field by the old
    wizard. Setup must move it to the api_key slot and restore a real model."""
    key = "sk-" + "a1" * 18
    config.CONFIG_PATH.write_text(json.dumps({
        "version": 1, "agent_name": "ahmi", "provider": "kimi",
        "model": key, "api_key": ""}), encoding="utf-8")
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    # Enter through every visible prompt (keep defaults); keep the stored key.
    monkeypatch.setattr(config, "_ask", lambda prompt, default="": default)
    monkeypatch.setattr(config, "_ask_secret",
                        lambda prompt, keep_existing=False: "")
    cfg = config.run_first_run_wizard()
    assert cfg["model"] == "kimi-k3"   # provider default, NOT the key
    assert cfg["api_key"] == key       # salvaged into the key slot
    assert config.needs_setup() is False


def test_apply_llm_config_never_bridges_key_shaped_model():
    saved = os.environ.get("PENTEST_LLM_MODEL")
    os.environ.pop("PENTEST_LLM_MODEL", None)
    try:
        config.apply_llm_config({"provider": "", "model": "sk-" + "a1" * 18,
                                 "base_url": "", "api_key": ""})
        assert "PENTEST_LLM_MODEL" not in os.environ
    finally:
        if saved is not None:
            os.environ["PENTEST_LLM_MODEL"] = saved


def test_load_config_defaults_on_missing_and_corrupt(cfg_env):
    cfg = config.load_config()
    assert cfg["agent_name"] == "zeroday"
    assert cfg["provider"] == ""

    config.CONFIG_PATH.write_text("{not json", encoding="utf-8")
    cfg2 = config.load_config()  # corrupt file must degrade, never raise
    assert cfg2["agent_name"] == "zeroday"


def test_config_roundtrip_preserves_identity(cfg_env):
    cfg = config.load_config()
    cfg.update(agent_name="nightwatch", persona="calm and thorough",
               provider="openai", model="gpt-4o-mini")
    config.save_config(cfg)
    back = config.load_config()
    assert back["agent_name"] == "nightwatch"
    assert back["persona"] == "calm and thorough"
    assert back["provider"] == "openai"


def test_wizard_non_tty_writes_defaults(cfg_env, monkeypatch):
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    cfg = config.run_first_run_wizard()
    assert cfg["agent_name"] == "zeroday"
    assert config.CONFIG_PATH.exists()


def test_soul_layering_is_idempotent(cfg_env):
    config._layer_soul("nightwatch", "calm and thorough")
    config._layer_soul("nightwatch", "calm and thorough")
    text = config.SOUL_PATH.read_text(encoding="utf-8")
    assert text.count("Operator identity (first-run setup)") == 1
    assert "nightwatch" in text and "calm and thorough" in text


def test_soul_layering_preserves_existing_content(cfg_env):
    config.SOUL_PATH.write_text("my custom rules", encoding="utf-8")
    config._layer_soul("nightwatch", "persona")
    text = config.SOUL_PATH.read_text(encoding="utf-8")
    assert "my custom rules" in text
    config._layer_soul("nightwatch2", "persona2")
    text2 = config.SOUL_PATH.read_text(encoding="utf-8")
    assert "my custom rules" in text2 and "nightwatch2" in text2
    assert "nightwatch." not in text2  # old wizard block replaced, not stacked


def test_apply_llm_config_never_overrides_explicit_env():
    # NOTE: plain os.environ with try/finally — monkeypatch.delenv would
    # *record* the setdefault'ed value and restore it at teardown (verified
    # live), leaking it into later tests.
    keys = ("PENTEST_LLM_PROVIDER", "PENTEST_LLM_MODEL", "PENTEST_LLM_BASE_URL")
    saved = {k: os.environ.get(k) for k in keys}
    try:
        os.environ["PENTEST_LLM_PROVIDER"] = "anthropic"
        os.environ.pop("PENTEST_LLM_MODEL", None)
        config.apply_llm_config({"provider": "openai", "model": "m1", "base_url": ""})
        assert os.environ["PENTEST_LLM_PROVIDER"] == "anthropic"  # env wins
        assert os.environ["PENTEST_LLM_MODEL"] == "m1"            # config fills gaps
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


# --------------------------------------------------------------------------
# CLI error guard
# --------------------------------------------------------------------------

def test_main_guard_turns_crashes_into_clean_errors(tmp_path, monkeypatch, capsys):
    from zeroday import cli
    monkeypatch.setattr(cli, "_main_impl",
                        lambda argv=None: 1 / 0)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr("pathlib.Path.home", lambda: tmp_path)
    rc = cli.main([])
    out = capsys.readouterr().out
    assert rc == 1
    assert "unexpected error" in out
    assert (tmp_path / ".zeroday" / "logs" / "errors.log").exists()


def test_main_guard_passes_through_system_exit(monkeypatch):
    from zeroday import cli

    def boom(argv=None):
        raise SystemExit(2)

    monkeypatch.setattr(cli, "_main_impl", boom)
    with pytest.raises(SystemExit):
        cli.main([])


def test_main_guard_returns_exit_codes(monkeypatch):
    from zeroday import cli
    monkeypatch.setattr(cli, "_main_impl", lambda argv=None: 0)
    assert cli.main([]) == 0
