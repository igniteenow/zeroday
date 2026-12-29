"""First-run configuration — the agent introduces itself once, then remembers.

Install should end with a working agent, not a README. The first time zeroday
runs on a machine it asks three questions (name, persona, brain), writes the
answers to ``~/.zeroday/config.json``, and layers the persona onto
``~/.zeroday/SOUL.md``. Every later run loads the same identity — the user
never repeats themselves, and scripts stay untouched because the wizard only
fires on an interactive terminal.

Config file (``~/.zeroday/config.json``)::

    {
      "version": 1,
      "agent_name": "zeroday",
      "persona": "senior autonomous pentest agent",
      "provider": "",          // "", openai, deepseek, openrouter, ollama,
                               // kimi, anthropic, custom
      "model": "",
      "base_url": "",
      "created_at": 1798000000.0
    }

Everything is optional; an empty provider means deterministic mode, which is
a complete agent on its own.
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

CONFIG_DIR = Path.home() / ".zeroday"
CONFIG_PATH = CONFIG_DIR / "config.json"
SOUL_PATH = CONFIG_DIR / "SOUL.md"

CONFIG_VERSION = 1

_PROVIDERS = ("", "openai", "deepseek", "openrouter", "ollama",
              "kimi", "anthropic", "custom")

_PROVIDER_KEY_HINTS = {
    "openai": "OPENAI_API_KEY",
    "deepseek": "DEEPSEEK_API_KEY",
    "openrouter": "OPENROUTER_API_KEY",
    "ollama": "(local Ollama needs no key; OLLAMA_API_KEY only for remote)",
    "kimi": "MOONSHOT_API_KEY or KIMI_API_KEY",
    "anthropic": "ANTHROPIC_API_KEY",
    "custom": "PENTEST_LLM_API_KEY",
}


def load_config() -> dict:
    """Read the persisted config; corrupt or missing files degrade to defaults."""
    cfg = {
        "version": CONFIG_VERSION,
        "agent_name": "zeroday",
        "persona": "",
        "provider": "",
        "model": "",
        "base_url": "",
        "created_at": None,
    }
    try:
        data = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            for k in cfg:
                if k in data:
                    cfg[k] = data[k]
    except Exception:
        pass
    return cfg


def save_config(cfg: dict) -> None:
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    cfg = dict(cfg, version=CONFIG_VERSION)
    CONFIG_PATH.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")


def is_first_run() -> bool:
    return not CONFIG_PATH.exists()


def _ask(prompt: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    try:
        answer = input(f"  {prompt}{suffix}: ").strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return default
    return answer or default


def _layer_soul(agent_name: str, persona: str) -> None:
    """Add the operator's persona to ~/.zeroday/SOUL.md without clobbering it."""
    block = (
        f"\n\n## Operator identity (first-run setup)\n"
        f"You are {agent_name}. {persona}\n"
    )
    try:
        existing = SOUL_PATH.read_text(encoding="utf-8") if SOUL_PATH.exists() else ""
        if "Operator identity (first-run setup)" in existing:
            # Replace a previous wizard block, keep everything else.
            existing = existing.split("\n\n## Operator identity (first-run setup)")[0]
        SOUL_PATH.parent.mkdir(parents=True, exist_ok=True)
        SOUL_PATH.write_text(existing.rstrip() + block, encoding="utf-8")
    except OSError:
        pass  # soul is a nicety, never a hard failure


def run_first_run_wizard() -> dict:
    """Interactive first-run setup. No-op (defaults) when not a TTY."""
    if not sys.stdin.isatty():
        cfg = load_config()
        if is_first_run():
            save_config(cfg)
        return cfg

    print()
    print("  zeroday — first-run setup")
    print("  -------------------------")
    print("  One time only. Everything here is changeable later in")
    print(f"  {CONFIG_PATH} and ~/.zeroday/SOUL.md.")
    print()

    agent_name = _ask("Agent name", "zeroday")
    persona = _ask("Persona (one line — how the agent should operate)",
                   "senior autonomous pentest agent: methodical, evidence-first, "
                   "never reports an unverified claim")
    print()
    print("  Brain (optional — deterministic mode is a complete agent without one):")
    for i, p in enumerate(_PROVIDERS):
        label = p or "none (deterministic)"
        print(f"    {i}. {label}")
    choice = _ask("Provider number", "0")
    try:
        provider = _PROVIDERS[int(choice)]
    except (ValueError, IndexError):
        provider = ""

    model = base_url = ""
    if provider:
        model = _ask("Model", "gpt-4o-mini" if provider in ("", "openai") else "")
        base_url = _ask("Base URL (blank for provider default)", "")
        hint = _PROVIDER_KEY_HINTS.get(provider, "")
        if hint:
            print(f"  -> set {hint} in your environment before hunting.")

    cfg = {
        "version": CONFIG_VERSION,
        "agent_name": agent_name,
        "persona": persona,
        "provider": provider,
        "model": model,
        "base_url": base_url,
        "created_at": time.time(),
    }
    save_config(cfg)
    _layer_soul(agent_name, persona)
    print()
    print(f"  {agent_name} is configured. Say what you want hunted.")
    print()
    return cfg


def apply_llm_config(cfg: dict) -> None:
    """Bridge the wizard's provider settings into the env the LLM layer reads.

    Uses ``os.environ.setdefault`` — explicit environment always wins over the
    config file, and CLI flags win over both (handled by the caller).
    """
    import os
    if cfg.get("provider"):
        os.environ.setdefault("PENTEST_LLM_PROVIDER", cfg["provider"])
    if cfg.get("model"):
        os.environ.setdefault("PENTEST_LLM_MODEL", cfg["model"])
    if cfg.get("base_url"):
        os.environ.setdefault("PENTEST_LLM_BASE_URL", cfg["base_url"])
