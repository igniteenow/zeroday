"""Provider-agnostic LLM configuration tests.

RED first: env-only provider presets and a native Anthropic adapter that keeps
the agent's OpenAI-style chat/tool surface.
"""

from __future__ import annotations

import json

from zeroday.llm import LLM


def test_deepseek_preset_env(monkeypatch):
    monkeypatch.setenv("PENTEST_LLM_PROVIDER", "deepseek")
    monkeypatch.setenv("DEEPSEEK_API_KEY", "ds-secret")
    llm = LLM()
    assert llm.provider == "deepseek"
    assert llm.base_url == "https://api.deepseek.com/v1"
    assert llm.model == "deepseek-chat"
    assert llm.enabled is True


def test_ollama_local_requires_no_key(monkeypatch):
    monkeypatch.setenv("PENTEST_LLM_PROVIDER", "ollama")
    monkeypatch.delenv("OLLAMA_API_KEY", raising=False)
    monkeypatch.delenv("PENTEST_LLM_API_KEY", raising=False)
    llm = LLM()
    assert llm.provider == "ollama"
    assert llm.base_url == "http://localhost:11434/v1"
    assert llm.enabled is True


def test_kimi_preset_env(monkeypatch):
    monkeypatch.setenv("PENTEST_LLM_PROVIDER", "kimi")
    monkeypatch.setenv("MOONSHOT_API_KEY", "moon-secret")
    llm = LLM()
    assert llm.provider == "kimi"
    assert llm.base_url == "https://api.moonshot.ai/v1"
    assert llm.model == "kimi-k3"
    assert llm.enabled is True


def test_custom_without_key_is_fail_closed(monkeypatch):
    for var in ("PENTEST_LLM_API_KEY", "OPENAI_API_KEY"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("PENTEST_LLM_PROVIDER", "custom")
    llm = LLM()
    assert llm.enabled is False
    assert llm.complete("s", "u") is None


def test_anthropic_chat_converts_text_and_tool_use(monkeypatch):
    monkeypatch.setenv("PENTEST_LLM_PROVIDER", "anthropic")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "anth-secret")
    llm = LLM(model="claude-sonnet-4-5")
    assert llm.provider == "anthropic"

    captured = {}

    class Resp:
        def raise_for_status(self):
            return None

        def json(self):
            return {
                "content": [
                    {"type": "text", "text": "I will call recon."},
                    {"type": "tool_use", "id": "toolu_1", "name": "recon", "input": {}},
                ]
            }

    def fake_post(url, json=None, headers=None, timeout=None):
        captured["url"] = url
        captured["json"] = json
        captured["headers"] = headers
        return Resp()

    monkeypatch.setattr("zeroday.llm.requests.post", fake_post)
    out = llm.chat(
        [
            {"role": "system", "content": "system"},
            {"role": "user", "content": "goal"},
        ],
        tools=[{"type": "function", "function": {
            "name": "recon", "description": "run recon", "parameters": {"type": "object", "properties": {}},
        }}],
    )
    assert captured["url"] == "https://api.anthropic.com/v1/messages"
    assert captured["headers"]["x-api-key"] == "anth-secret"
    assert captured["json"]["system"] == "system"
    assert captured["json"]["tools"][0]["name"] == "recon"
    msg = out["choices"][0]["message"]
    assert msg["content"] == "I will call recon."
    assert msg["tool_calls"][0]["function"]["name"] == "recon"
    assert json.loads(msg["tool_calls"][0]["function"]["arguments"]) == {}
