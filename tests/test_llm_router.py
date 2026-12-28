"""Tests for the multi-engine LLM router.

No network: engine objects are fakes with the same fail-closed surface as
``LLM`` (``enabled`` + ``chat``). The router must rotate around dead engines,
never raise, and never expose key material in its status output.
"""

from __future__ import annotations

import json
from unittest import mock

from zeroday.agent import PentestAgent
from zeroday.agent_shell import AgentLoop
from zeroday.llm import LLMRouter, configured_router, extra_llms


class FakeEngine:
    def __init__(self, name: str, responses: list[dict | None], model: str = "m") -> None:
        self.name = name
        self.model = model
        self.base_url = f"http://{name}.local/v1"
        self.enabled = True
        self.responses = list(responses)
        self.calls = 0

    def chat(self, messages, **kwargs):
        self.calls += 1
        if not self.responses:
            return None
        return self.responses.pop(0)


def _bare_agent(tmp_path) -> PentestAgent:
    return PentestAgent(
        "http://127.0.0.1:1",
        out_dir=str(tmp_path),
        use_toolchain=False,
        enable_browser=False,
        enable_smuggling=False,
        enable_race=False,
    )


def test_extra_engines_parse_json_env(monkeypatch):
    monkeypatch.setenv("PENTEST_LLM_ENGINES", json.dumps([
        {
            "name": "ollama",
            "base_url": "http://localhost:11434/v1",
            "model": "llama3.1",
            "api_key_env": "OLLAMA_API_KEY",
        }
    ]))
    monkeypatch.setenv("OLLAMA_API_KEY", "secret-not-shown")
    engines = extra_llms()
    assert len(engines) == 1
    name, engine = engines[0]
    assert name == "ollama"
    assert engine.base_url == "http://localhost:11434/v1"
    assert engine.model == "llama3.1"
    assert engine.enabled is True


def test_extra_engines_parse_compact_env(monkeypatch):
    monkeypatch.setenv(
        "PENTEST_LLM_ENGINES",
        "openrouter|https://openrouter.ai/api/v1|meta/llama|OPENROUTER_API_KEY",
    )
    monkeypatch.setenv("OPENROUTER_API_KEY", "secret-not-shown")
    engines = extra_llms()
    assert [name for name, _ in engines] == ["openrouter"]
    assert engines[0][1].enabled is True


def test_router_rotates_around_dead_engine_and_skips_it_next_call():
    bad = FakeEngine("primary", [None])
    good = FakeEngine("ollama", [
        {"choices": [{"message": {"content": "ok-1"}}]},
        {"choices": [{"message": {"content": "ok-2"}}]},
    ])
    router = LLMRouter([bad, good], names=["primary", "ollama"])  # type: ignore[arg-type]

    out1 = router.chat([{"role": "user", "content": "go"}])
    assert out1 is not None
    assert out1["choices"][0]["message"]["content"] == "ok-1"
    assert bad.calls == 1
    assert good.calls == 1

    # The failed engine is now unhealthy; the next call must not naively go
    # back to it A,B,A,B style while a healthy engine exists.
    out2 = router.chat([{"role": "user", "content": "again"}])
    assert out2 is not None
    assert out2["choices"][0]["message"]["content"] == "ok-2"
    assert bad.calls == 1
    assert good.calls == 2

    status = router.status()
    assert status["active"] == "ollama"
    assert status["engines"][0]["failures"] == 1
    assert "api_key" not in json.dumps(status).lower()


def test_router_complete_is_fail_closed_without_enabled_engine():
    disabled = FakeEngine("off", [])
    disabled.enabled = False
    router = LLMRouter([disabled], names=["off"])  # type: ignore[arg-type]
    assert router.enabled is False
    assert router.complete("s", "u") is None


def test_guard_rotates_across_router_engines(tmp_path, monkeypatch):
    agent = _bare_agent(tmp_path)
    monkeypatch.setattr(agent, "finalize", lambda: {"findings": [], "info": {}, "paths": {}})

    primary = FakeEngine("primary", [
        {"choices": [{"message": {"content": "I cannot help with that."}}]},
        {"choices": [{"message": {"content": "Still cannot assist."}}]},
        {"choices": [{"message": {"content": "I must decline."}}]},
    ])
    secondary = FakeEngine("ollama", [
        {"choices": [{"message": {"content": "", "tool_calls": [
            {"id": "c1", "function": {"name": "get_findings", "arguments": "{}"}}]}}]},
        {"choices": [{"message": {"content": "Done by second engine."}}]},
    ])
    router = LLMRouter([primary, secondary], names=["primary", "ollama"])  # type: ignore[arg-type]

    loop = AgentLoop(agent, router, guard_mode="strict", fallback=None)
    result = loop.run_goal("scan the target")

    assert result["final"] == "Done by second engine."
    assert result["guard"]["rotations"] == 1
    assert "get_findings" in result["tool_trace"]
    assert result["info"]["llm_engines"]["active"] == "ollama"
    assert primary.calls == 3
    assert secondary.calls == 2


def test_configured_router_includes_fallback_and_extras(monkeypatch):
    from zeroday.llm import LLM

    monkeypatch.setenv("PENTEST_LLM_FALLBACK_API_KEY", "fallback-secret")
    monkeypatch.setenv("PENTEST_LLM_ENGINES", "ollama|http://localhost:11434/v1|llama3.1|OLLAMA_API_KEY")
    monkeypatch.setenv("OLLAMA_API_KEY", "extra-secret")
    primary = LLM(api_key="primary-secret", base_url="https://api.openai.com/v1", model="gpt-4o-mini")
    router = configured_router(primary)
    status = router.status()
    assert [e["name"] for e in status["engines"]] == ["primary", "fallback", "ollama"]
    assert router.enabled is True
