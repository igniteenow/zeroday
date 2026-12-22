"""Tests for the agent soul: layered identity loading + injection into the loop.

No network. The bundled SOUL.md ships at the repo root; user/project layers
are exercised with monkeypatched home/cwd.
"""

from __future__ import annotations

from pathlib import Path
from unittest import mock

from zeroday.agent import PentestAgent
from zeroday.agent_shell import AgentLoop
from zeroday.soul import load_soul, soul_paths


def test_bundled_soul_loads_and_states_identity():
    soul = load_soul()
    assert "zeroday" in soul
    # The bundled identity carries the evidence-discipline principle.
    assert "Precision with proof" in soul


def test_user_layer_stacks_on_top(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".zeroday").mkdir(parents=True)
    (home / ".zeroday" / "SOUL.md").write_text(
        "OPERATOR RULE: never run active exploits this engagement.", encoding="utf-8"
    )
    monkeypatch.setattr(Path, "home", staticmethod(lambda: home))
    soul = load_soul()
    assert "Precision with proof" in soul  # bundled base survives
    assert "OPERATOR RULE" in soul  # user layer appended


def test_project_layer_stacks(tmp_path, monkeypatch):
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "SOUL.md").write_text("PROJECT RULE: staging environment only.", encoding="utf-8")
    monkeypatch.chdir(proj)
    soul = load_soul()
    assert "PROJECT RULE" in soul


def test_soul_paths_lists_bundled():
    paths = soul_paths()
    assert any(p.endswith("SOUL.md") for p in paths)


def test_soul_missing_everywhere_falls_back(tmp_path, monkeypatch):
    """With no files at all the default identity is returned, never an error."""
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(Path, "home", staticmethod(lambda: home))
    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    monkeypatch.chdir(empty_dir)
    monkeypatch.setattr("zeroday.soul._BUNDLED", tmp_path / "nope" / "SOUL.md")
    soul = load_soul()
    assert "zeroday" in soul  # _DEFAULT fallback


def test_loop_system_prompt_carries_the_soul(tmp_path, monkeypatch):
    agent = PentestAgent(
        "http://127.0.0.1:1",
        out_dir=str(tmp_path),
        use_toolchain=False,
        enable_browser=False,
        enable_smuggling=False,
        enable_race=False,
    )
    monkeypatch.setattr(agent, "finalize", lambda: {"findings": [], "info": {}, "paths": {}})

    captured: list[list[dict]] = []

    llm = mock.Mock()
    llm.enabled = True

    def chat(messages, **kwargs):
        captured.append(messages)
        return {"choices": [{"message": {"content": "DONE"}}]}

    llm.chat.side_effect = chat

    AgentLoop(agent, llm).run_goal("quick check")

    system = captured[0][0]["content"]
    assert "# Who you are" in system
    assert "Precision with proof" in system
    assert "penetration-testing agent" in system  # base prompt still present
