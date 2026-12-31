"""In-app model settings — configure, test, and switch providers without
editing config files. Opened from the deck with Ctrl+S or /settings.

One saved profile per provider (model + base_url + key reference). Secrets
go to the OS credential store when available (Windows Credential Manager,
macOS Keychain, Linux Secret Service) and are otherwise session-only
environment variables — never written to config files, logs, or the UI.

Test Connection exercises the PROPOSED settings with a minimal text-only
request; the active profile is untouched until Save & Activate succeeds.
A failed test or save keeps the screen open with the proposed values intact.
"""

from __future__ import annotations

import os

from textual import on, work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal
from textual.screen import ModalScreen
from textual.widgets import Button, Collapsible, Input, Label, Select, Static

from .chat import _actionable
from .config import (activate_env, keyring_available, load_config,
                     load_profiles, load_secret, provider_key_env,
                     save_profile)
from .llm import PROVIDER_PRESETS, LLM
from .tui_theme import ACCENT, BORDER, MUTED, PRIMARY, STATUS_CRIT, STATUS_GOOD, TEXT

_PROVIDERS = [
    ("deepseek", "DeepSeek"),
    ("kimi", "Kimi K3 (Moonshot AI)"),
    ("anthropic", "Claude (Anthropic)"),
    ("openai", "OpenAI"),
    ("ollama", "Ollama (local)"),
    ("custom", "Local / OpenAI-compatible (LM Studio…"),
]

# Documented defaults (shown in Advanced; verified against official docs):
# deepseek  https://api.deepseek.com/v1     models: deepseek-chat/-reasoner
# kimi      https://api.moonshot.ai/v1      model: kimi-k3 (Moonshot docs)
# anthropic https://api.anthropic.com       native /v1/messages protocol
# openai    https://api.openai.com/v1
# ollama    http://localhost:11434/v1       keyless local server
# custom    http://localhost:1234/v1        LM Studio default
_CUSTOM_DEFAULT = {"base_url": "http://localhost:1234/v1", "model": ""}

CSS = """
SettingsScreen { align: center middle; }
#settings-panel { width: 74; height: auto; max-height: 90%; overflow-y: auto;
                  background: #1a1a2e; border: solid #CD7F32; padding: 1 2; }
#settings-title { height: 1; margin-bottom: 1; }
.settings-row { height: auto; margin: 0 0 1 0; }
.settings-row Label { width: 12; padding-top: 1; }
.settings-row Input { width: 1fr; }
#provider-select { width: 1fr; }
#settings-status { height: auto; min-height: 1; margin: 1 0; }
#settings-buttons { height: 3; align: center middle; }
#settings-buttons Button { margin: 0 1; }
"""


class SettingsScreen(ModalScreen):
    """Configure, test, and switch the active brain."""

    CSS = CSS
    BINDINGS = [Binding("escape", "cancel", "cancel", show=False)]

    def __init__(self) -> None:
        super().__init__()
        self._cfg = load_config()
        self._profiles = load_profiles()
        self._testing = False

    def compose(self) -> ComposeResult:
        active = self._cfg.get("provider") or ""
        with Container(id="settings-panel"):
            yield Static(
                f"[bold {PRIMARY}]Settings[/] [{MUTED}]· active: "
                f"{active or 'none'} · {self._cfg.get('model') or '—'}[/]",
                id="settings-title", markup=True)
            with Horizontal(classes="settings-row"):
                yield Label("Provider")
                yield Select([(name, pid) for pid, name in _PROVIDERS],
                             value=active if active else "deepseek",
                             id="provider-select", allow_blank=False)
            with Horizontal(classes="settings-row"):
                yield Label("Model ID")
                yield Input(id="model-input",
                            placeholder="e.g. deepseek-chat")
            with Horizontal(classes="settings-row"):
                yield Label("API key")
                yield Input(id="key-input", password=True,
                            placeholder="leave blank to keep the saved key")
            with Collapsible(title="Advanced — protocol & base URL",
                             collapsed=True, id="advanced"):
                yield Static(id="protocol-note", markup=True)
                yield Input(id="base-url-input", placeholder="base URL")
            yield Static("", id="settings-status", markup=True)
            with Horizontal(id="settings-buttons"):
                yield Button("Test Connection", id="test-btn")
                yield Button("Save & Activate", id="save-btn", variant="primary")
                yield Button("Cancel", id="cancel-btn")

    def on_mount(self) -> None:
        self._prefill(self._provider())

    # ------------------------------------------------------------- helpers

    def _provider(self) -> str:
        return str(self.query_one("#provider-select", Select).value)

    def _preset(self, provider: str) -> dict:
        if provider == "custom":
            return dict(_CUSTOM_DEFAULT)
        return dict(PROVIDER_PRESETS.get(provider) or _CUSTOM_DEFAULT)

    def _prefill(self, provider: str) -> None:
        profile = self._profiles.get(provider) or {}
        preset = self._preset(provider)
        self.query_one("#model-input", Input).value = (
            profile.get("model") or preset.get("model") or "")
        self.query_one("#base-url-input", Input).value = (
            profile.get("base_url") or preset.get("base_url") or "")
        protocol = ("Anthropic native /v1/messages"
                    if provider == "anthropic"
                    else "OpenAI-compatible /chat/completions")
        keyless = preset.get("keyless")
        self.query_one("#protocol-note", Static).update(
            f"[{MUTED}]protocol: {protocol} · default base: "
            f"{preset.get('base_url') or '—'}"
            + (" · keyless local server" if keyless else "") + "[/]")
        key_input = self.query_one("#key-input", Input)
        if keyless:
            key_input.placeholder = "not required for this provider"
        elif load_secret(provider):
            key_input.placeholder = "saved — leave blank to keep it"
        else:
            key_input.placeholder = "paste the provider API key"

    def _status(self, text: str) -> None:
        self.query_one("#settings-status", Static).update(text)

    def _proposed(self) -> tuple[str, str, str, str]:
        provider = self._provider()
        preset = self._preset(provider)
        model = self.query_one("#model-input", Input).value.strip() \
            or preset.get("model") or ""
        base = self.query_one("#base-url-input", Input).value.strip() \
            or preset.get("base_url") or ""
        key = self.query_one("#key-input", Input).value.strip() \
            or load_secret(provider)
        return provider, model, base, key

    # ------------------------------------------------------------- events

    @on(Select.Changed, "#provider-select")
    def _provider_changed(self, event: Select.Changed) -> None:
        self._prefill(str(event.value))
        self._status("")

    @on(Button.Pressed, "#cancel-btn")
    def _cancel(self) -> None:
        self.dismiss(None)

    def action_cancel(self) -> None:
        self.dismiss(None)

    @on(Button.Pressed, "#test-btn")
    def _test(self) -> None:
        if self._testing:
            return
        provider, model, base, key = self._proposed()
        preset = self._preset(provider)
        if not key and not preset.get("keyless"):
            self._status(f"[{STATUS_CRIT}]✗ no API key — paste one, or the "
                         f"saved key is used when present[/]")
            return
        if not model:
            self._status(f"[{STATUS_CRIT}]✗ model ID is required[/]")
            return
        self._testing = True
        self._status(f"[{MUTED}]testing {provider} · {model} — one minimal "
                     f"request, nothing saved…[/]")
        self._run_test(provider, model, base, key)

    @work(thread=True)
    def _run_test(self, provider: str, model: str, base: str, key: str) -> None:
        """Ping the PROPOSED settings. The active profile is never touched."""
        try:
            brain = LLM(api_key=key, base_url=base, model=model,
                        provider=provider, timeout=10.0)
            reply = brain.complete("Reply with the single word: ok",
                                   "ping", temperature=0.0, max_tokens=8)
            warnings = list(getattr(brain, "config_warnings", []) or [])
            if reply:
                note = f" [{MUTED}]({' ; '.join(warnings)})[/]" if warnings else ""
                self.app.call_from_thread(
                    self._status,
                    f"[{STATUS_GOOD}]✓ {provider} · {model} responded[/]{note}")
            else:
                reason = _actionable(getattr(brain, "last_error", None))
                self.app.call_from_thread(
                    self._status,
                    f"[{STATUS_CRIT}]✗ {provider} · {model} — {reason}[/]")
        except Exception as e:
            self.app.call_from_thread(
                self._status,
                f"[{STATUS_CRIT}]✗ {type(e).__name__}: {e}[/]")
        finally:
            self.app.call_from_thread(self._end_test)

    def _end_test(self) -> None:
        self._testing = False

    @on(Button.Pressed, "#save-btn")
    def _save(self) -> None:
        provider, model, base, key = self._proposed()
        entered_key = self.query_one("#key-input", Input).value.strip()
        preset = self._preset(provider)
        if not model:
            self._status(f"[{STATUS_CRIT}]✗ model ID is required[/]")
            return
        if not key and not preset.get("keyless"):
            self._status(f"[{STATUS_CRIT}]✗ this provider needs an API "
                         f"key[/]")
            return
        try:
            profile = save_profile(provider, model, base, entered_key)
        except Exception as e:
            # Active profile untouched; proposed values stay for correction.
            self._status(f"[{STATUS_CRIT}]✗ save failed — {type(e).__name__}: "
                         f"{e}[/]")
            return
        # Activate for the NEXT message; an in-flight request keeps the
        # provider it started with (it holds its own client object).
        activate_env(provider, model, base, load_secret(provider))
        self.dismiss({"provider": provider, "model": model,
                      "key_ref": profile.get("key_ref") or
                      ("keyless" if preset.get("keyless") else "saved"),
                      "keyring": keyring_available()})
