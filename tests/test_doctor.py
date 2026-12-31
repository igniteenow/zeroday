"""Tests for `zeroday doctor`: environment self-check on any OS."""

from __future__ import annotations

import json

from zeroday.doctor import format_text, main, run_checks


def test_run_checks_shape():
    report = run_checks()
    assert report["platform"]["os"]
    assert isinstance(report["platform"]["python_ok"], bool)
    # Every tool group is present and each tool maps to a bool.
    for group, tools in report["tools"].items():
        assert tools and all(isinstance(v, bool) for v in tools.values())
    # LLM vars reported as set/unset booleans, never values.
    assert all(isinstance(v, bool) for v in report["llm"].values())
    # State dirs checked, each with a writable flag.
    assert all("writable" in d for d in report["state_dirs"])


def test_report_is_json_serializable():
    json.dumps(run_checks())


def test_format_text_covers_sections():
    text = format_text(run_checks())
    for section in ("Platform", "External tools", "LLM configuration",
                    "State directories"):
        assert section in text
    # Never leaks env var VALUES — only names.
    assert "PENTEST_LLM_API_KEY" in text


def test_main_json_mode(capsys):
    rc = main(["--json", "--no-ping"])  # tests never touch the network
    assert rc == 0
    out = capsys.readouterr().out
    assert json.loads(out)["platform"]["os"]


def test_main_text_mode(capsys):
    rc = main(["--no-ping"])
    assert rc == 0
    assert "zeroday doctor" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# Brain live-ping: "is it the agent or the key?" answered by one command
# ---------------------------------------------------------------------------

def _fake_brain(monkeypatch, engines):
    import zeroday.doctor as doctor

    class FakeRouter:
        def __init__(self, engines):
            self.engines = engines

        @property
        def enabled(self):
            return any(getattr(e, "enabled", False) for e in self.engines)

    monkeypatch.setattr("zeroday.config.load_config", lambda: {})
    monkeypatch.setattr("zeroday.config.apply_llm_config", lambda cfg: None)
    monkeypatch.setattr("zeroday.llm.LLM", lambda *a, **k: object())
    monkeypatch.setattr("zeroday.llm.configured_router",
                        lambda *a, **k: FakeRouter(engines))
    return doctor


def test_brain_check_ok_and_disabled():
    from types import SimpleNamespace

    good = SimpleNamespace(provider="kimi", model="kimi-k3", enabled=True,
                           last_error=None,
                           complete=lambda *a, **k: "ok")
    off = SimpleNamespace(provider="custom", model="gpt-4o-mini",
                          enabled=False)
    import zeroday.doctor as doctor
    import unittest.mock as mock

    class FakeRouter:
        engines = [good, off]
        enabled = True

    with mock.patch("zeroday.llm.configured_router", lambda *a, **k: FakeRouter()), \
            mock.patch("zeroday.llm.LLM", lambda *a, **k: object()), \
            mock.patch("zeroday.config.load_config", lambda: {}), \
            mock.patch("zeroday.config.apply_llm_config", lambda cfg: None):
        out = doctor._brain_check()
    assert out["engines"][0]["status"] == "ok"
    assert out["engines"][1]["status"] == "disabled — no key"


def test_brain_check_reports_reason_and_redacts_keys():
    from types import SimpleNamespace
    import unittest.mock as mock

    import zeroday.doctor as doctor

    key = "sk-" + "a1" * 18
    bad = SimpleNamespace(
        provider="deepseek", model="deepseek-chat", enabled=True,
        last_error=f"HTTPError: 401 Client Error: Unauthorized key={key}",
        complete=lambda *a, **k: None)

    class FakeRouter:
        engines = [bad]
        enabled = True

    with mock.patch("zeroday.llm.configured_router", lambda *a, **k: FakeRouter()), \
            mock.patch("zeroday.llm.LLM", lambda *a, **k: object()), \
            mock.patch("zeroday.config.load_config", lambda: {}), \
            mock.patch("zeroday.config.apply_llm_config", lambda cfg: None):
        out = doctor._brain_check()
    status = out["engines"][0]["status"]
    assert status.startswith("unreachable: HTTPError: 401")
    assert key not in status
    assert "sk-…" in status


def test_main_renders_brain_section(capsys):
    import unittest.mock as mock

    import zeroday.doctor as doctor

    with mock.patch.object(doctor, "_brain_check", lambda timeout=8.0: {
            "enabled": True,
            "engines": [{"provider": "deepseek", "model": "deepseek-chat",
                         "status": "unreachable: HTTPError: 401"}]}):
        rc = doctor.main([])
    assert rc == 0
    out = capsys.readouterr().out
    assert "Brain (live ping" in out
    assert "401" in out
