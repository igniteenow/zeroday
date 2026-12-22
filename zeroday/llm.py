"""Optional LLM reasoning layer (OpenAI-compatible). Fail-closed.

The agent never *requires* an LLM. If no API key is configured, ``LLM.enabled``
is ``False`` and every call is skipped — the deterministic engine still runs and
still produces a complete report. Configuration is read from the environment
(never hardcoded, never written to disk):

- ``PENTEST_LLM_API_KEY``   (fallback: ``OPENAI_API_KEY``)
- ``PENTEST_LLM_BASE_URL``  (fallback: ``OPENAI_BASE_URL``; default ``https://api.openai.com/v1``)
- ``PENTEST_LLM_MODEL``     (default ``gpt-4o-mini``)

Compatible with OpenAI, DeepSeek (``https://api.deepseek.com/v1``,
``deepseek-chat``), OpenRouter, Ollama, LM Studio and any OpenAI-compatible
endpoint. Uses only the existing ``requests`` dependency — no SDK, no new pins.
"""

from __future__ import annotations

import json
import os
import re

import requests

DEFAULT_MODEL = "gpt-4o-mini"
DEFAULT_BASE_URL = "https://api.openai.com/v1"


def _env(*names: str, default: str | None = None) -> str | None:
    for n in names:
        v = os.environ.get(n)
        if v:
            return v
    return default


class LLM:
    """A thin OpenAI-compatible chat-completions client with a soft failure mode."""

    def __init__(
        self,
        api_key: str | None = None,
        base_url: str | None = None,
        model: str | None = None,
        timeout: float = 60.0,
    ) -> None:
        self.api_key = (
            api_key if api_key is not None
            else _env("PENTEST_LLM_API_KEY", "OPENAI_API_KEY")
        )
        self.base_url = (
            base_url if base_url is not None
            else _env("PENTEST_LLM_BASE_URL", "OPENAI_BASE_URL", default=DEFAULT_BASE_URL)
        ).rstrip("/")
        self.model = model if model is not None else _env("PENTEST_LLM_MODEL", default=DEFAULT_MODEL)
        self.timeout = timeout

    @property
    def enabled(self) -> bool:
        return bool(self.api_key)

    def complete(
        self,
        system: str,
        user: str,
        *,
        temperature: float = 0.2,
        max_tokens: int = 1200,
    ) -> str | None:
        """Return the assistant's text, or ``None`` if unavailable or the call failed.

        Never raises: any transport/API error degrades to ``None`` so the rest of
        the agent keeps running in deterministic mode.
        """
        if not self.enabled:
            return None
        out = self.chat(
            [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            temperature=temperature,
            max_tokens=max_tokens,
        )
        if not out:
            return None
        try:
            return out["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError):
            return None

    def chat(
        self,
        messages: list[dict],
        *,
        temperature: float = 0.2,
        max_tokens: int = 1200,
        tools: list[dict] | None = None,
    ) -> dict | None:
        """Send an arbitrary message list; return the full response JSON (or None).

        This is the general form used by the AI-agent attack engine, which needs
        to inspect ``tool_calls`` and raw output, not just the text content.
        """
        if not self.enabled:
            return None
        payload: dict = {
            "model": self.model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
        }
        if tools:
            payload["tools"] = tools
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }
        try:
            r = requests.post(
                f"{self.base_url}/chat/completions",
                json=payload,
                headers=headers,
                timeout=self.timeout,
            )
            r.raise_for_status()
            return r.json()
        except Exception:
            return None

    @staticmethod
    def parse_json(text: str | None) -> dict | None:
        """Leniently extract a JSON object from an LLM response (fences tolerated)."""
        if not text:
            return None
        m = re.search(r"\{[\s\S]*\}", text)
        if not m:
            return None
        try:
            return json.loads(m.group(0))
        except Exception:
            return None


def fallback_llm(timeout: float = 60.0) -> "LLM | None":
    """The guard-mode fallback brain, configured separately from the primary.

    Read from ``PENTEST_LLM_FALLBACK_API_KEY`` / ``_BASE_URL`` / ``_MODEL``
    (e.g. a local Ollama at http://localhost:11434/v1). Returns ``None`` when
    unconfigured — rotation is simply skipped then.
    """
    key = _env("PENTEST_LLM_FALLBACK_API_KEY")
    if not key:
        return None
    return LLM(
        api_key=key,
        base_url=_env("PENTEST_LLM_FALLBACK_BASE_URL",
                      default="http://localhost:11434/v1"),
        model=_env("PENTEST_LLM_FALLBACK_MODEL", default="llama3.1"),
        timeout=timeout,
    )
