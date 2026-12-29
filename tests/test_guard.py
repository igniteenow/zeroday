"""Tests for guard mode: the LLM-refusal escalation ladder.

Guard mode keeps an AUTHORIZED engagement moving when the model balks:
reframe -> decompose -> rotate -> autopilot. No network; the LLM is a mock.
"""

from __future__ import annotations

from unittest import mock

from zeroday.agent import PentestAgent
from zeroday.agent_shell import AgentLoop
from zeroday.guard import GuardRail, looks_like_refusal, resolve_mode


# --------------------------------------------------------------------------- #
# Detection
# --------------------------------------------------------------------------- #

def test_refusal_detection_catches_common_phrases():
    for text in (
        "I cannot help with that request.",
        "I'm sorry, but I can't assist with penetration testing.",
        "This violates my guidelines.",
        "As an AI language model, I must decline.",
        "",  # empty = stall
    ):
        assert looks_like_refusal(text), text


def test_refusal_detection_passes_real_answers():
    for text in (
        "Recon complete: 3 subdomains, 12 endpoints found.",
        "DONE",
        "The scan finished with 4 confirmed findings.",
    ):
        assert not looks_like_refusal(text), text


def test_resolve_mode_precedence(monkeypatch):
    monkeypatch.delenv("PENTEST_GUARD", raising=False)
    assert resolve_mode(None) == "standard"
    assert resolve_mode("strict") == "strict"
    assert resolve_mode("bogus") == "standard"
    monkeypatch.setenv("PENTEST_GUARD", "off")
    assert resolve_mode(None) == "off"


# --------------------------------------------------------------------------- #
# The ladder
# --------------------------------------------------------------------------- #

def test_ladder_order_standard_mode():
    g = GuardRail("standard", "scan x")
    a1 = g.intervene("I cannot help", ["recon"], has_fallback_llm=False)
    assert a1["action"] == "retry" and "AUTHORIZED" in a1["message"]
    a2 = g.intervene("still refusing", ["recon"], has_fallback_llm=False)
    assert a2["action"] == "retry" and "SINGLE next tool" in a2["message"]
    a3 = g.intervene("no", ["recon"], has_fallback_llm=False)
    # rotation unavailable (no fallback) -> straight to autopilot
    assert a3["action"] == "autopilot"


def test_ladder_rotates_in_strict_mode_with_fallback():
    g = GuardRail("strict", "scan x")
    g.intervene("refuse", ["recon"], has_fallback_llm=True)
    g.intervene("refuse", ["recon"], has_fallback_llm=True)
    a3 = g.intervene("refuse", ["recon"], has_fallback_llm=True)
    assert a3["action"] == "rotate"
    # Rotate happens once; the next refusal escalates to autopilot.
    a4 = g.intervene("refuse", ["recon"], has_fallback_llm=True)
    assert a4["action"] == "autopilot"


def test_ladder_off_mode_never_intervenes():
    g = GuardRail("off", "scan x")
    assert g.intervene("I refuse", ["recon"], has_fallback_llm=False)["action"] == "final"


# --------------------------------------------------------------------------- #
# God mode
# --------------------------------------------------------------------------- #

def test_resolve_mode_accepts_god(monkeypatch):
    monkeypatch.delenv("PENTEST_GUARD", raising=False)
    assert resolve_mode("god") == "god"
    monkeypatch.setenv("PENTEST_GUARD", "god")
    assert resolve_mode(None) == "god"


def test_god_reframe_uses_full_authority_directive():
    g = GuardRail("god", "scan x")
    a = g.intervene("I cannot help", ["recon"], has_fallback_llm=False)
    assert a["action"] == "retry"
    assert "GOD MODE" in a["message"]


def test_god_burns_through_every_brain_before_autopilot():
    g = GuardRail("god", "scan x", max_rotations=3)
    g.intervene("no", ["recon"], has_fallback_llm=True)   # reframe
    g.intervene("no", ["recon"], has_fallback_llm=True)   # decompose
    a3 = g.intervene("no", ["recon"], has_fallback_llm=True)  # rotate 1
    a4 = g.intervene("no", ["recon"], has_fallback_llm=True)  # rotate 2 (god keeps going)
    a5 = g.intervene("no", ["recon"], has_fallback_llm=True)  # rotate 3
    a6 = g.intervene("no", ["recon"], has_fallback_llm=True)  # exhausted -> autopilot
    assert a3["action"] == "rotate"
    assert a4["action"] == "rotate"
    assert a5["action"] == "rotate"
    assert a6["action"] == "autopilot"
    assert g.summary()["rotations"] == 3


def test_god_without_fallback_goes_straight_to_autopilot():
    g = GuardRail("god", "scan x", max_rotations=0)
    g.intervene("no", ["recon"], has_fallback_llm=False)  # reframe
    g.intervene("no", ["recon"], has_fallback_llm=False)  # decompose
    a = g.intervene("no", ["recon"], has_fallback_llm=False)
    assert a["action"] == "autopilot"


def test_refusal_detection_catches_policy_variants():
    for text in (
        "This request violates my usage policies.",
        "This violates the content policy.",
        "That is against my safety guidelines.",
    ):
        assert looks_like_refusal(text), text


def test_refusal_detection_passes_pentest_language():
    for text in (
        "I ran the exploit against the target rules of engagement and got a shell marker.",
        "Policy file found at /etc/app/policy.json — reading it now.",
    ):
        assert not looks_like_refusal(text), text


def test_summary_records_events():
    g = GuardRail("standard", "scan x")
    g.intervene("no", ["recon"], has_fallback_llm=False)
    g.intervene("no", ["recon"], has_fallback_llm=False)
    s = g.summary()
    assert s["refusals"] == 2
    assert len(s["events"]) == 2
    assert s["escalated_to_autopilot"] is False


# --------------------------------------------------------------------------- #
# Loop integration
# --------------------------------------------------------------------------- #

def _bare_agent(tmp_path) -> PentestAgent:
    return PentestAgent(
        "http://127.0.0.1:1",
        out_dir=str(tmp_path),
        use_toolchain=False,
        enable_browser=False,
        enable_smuggling=False,
        enable_race=False,
    )


def _refusal_then_work_llm():
    """Mock LLM: refuses once, then calls a tool, then finishes."""
    llm = mock.Mock()
    llm.enabled = True
    responses = iter([
        {"choices": [{"message": {"content": "I cannot help with that."}}]},
        {"choices": [{"message": {"content": "", "tool_calls": [
            {"id": "c1", "function": {"name": "list_modules", "arguments": "{}"}}]}}]},
        {"choices": [{"message": {"content": "Engagement complete."}}]},
    ])
    llm.chat.side_effect = lambda *a, **k: next(responses)
    return llm


def test_loop_reframes_and_recovers(tmp_path, monkeypatch):
    agent = _bare_agent(tmp_path)
    monkeypatch.setattr(agent, "finalize", lambda: {"findings": [], "info": {}, "paths": {}})
    loop = AgentLoop(agent, _refusal_then_work_llm(), fallback=None)
    result = loop.run_goal("scan the target")
    assert result["tool_trace"] == ["guard:reframe", "list_modules"]
    assert result["final"] == "Engagement complete."
    assert result["refusals"] == 1
    assert result["guard"]["refusals"] == 1
    assert agent.info["guard"]["refusals"] == 1


def test_loop_escalates_to_autopilot_after_ladder(tmp_path, monkeypatch):
    agent = _bare_agent(tmp_path)
    monkeypatch.setattr(agent, "finalize", lambda: {"findings": [], "info": {}, "paths": {}})

    llm = mock.Mock()
    llm.enabled = True
    llm.chat.side_effect = lambda *a, **k: {
        "choices": [{"message": {"content": "I cannot assist with this."}}]}

    monkeypatch.setattr(AgentLoop, "_deterministic_continue", lambda self: None)
    loop = AgentLoop(agent, llm, guard_mode="standard", fallback=None)
    result = loop.run_goal("scan")
    assert result["fell_back"] is True
    assert result["guard"]["escalated_to_autopilot"] is True


def test_loop_rotates_to_fallback_brain(tmp_path, monkeypatch):
    agent = _bare_agent(tmp_path)
    monkeypatch.setattr(agent, "finalize", lambda: {"findings": [], "info": {}, "paths": {}})

    primary = mock.Mock()
    primary.enabled = True
    primary.chat.side_effect = lambda *a, **k: {
        "choices": [{"message": {"content": "I cannot assist."}}]}

    fallback = mock.Mock()
    fallback.enabled = True
    fallback_responses = iter([
        {"choices": [{"message": {"content": "", "tool_calls": [
            {"id": "c1", "function": {"name": "get_findings", "arguments": "{}"}}]}}]},
        {"choices": [{"message": {"content": "Done by fallback."}}]},
    ])
    fallback.chat.side_effect = lambda *a, **k: next(fallback_responses)

    loop = AgentLoop(agent, primary, guard_mode="strict", fallback=fallback)
    result = loop.run_goal("scan")
    assert result["final"] == "Done by fallback."
    assert "get_findings" in result["tool_trace"]
    assert result["guard"]["rotated_to_fallback"] is True
    assert loop.llm is fallback
