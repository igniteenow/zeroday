"""Tests for recon_tools, dorking, and the LLM refusal-resilience layer.

No live network: native HTTP sources are mocked, external tools are exercised
through the `_which` gate (absent => graceful skip), and the refusal loop is
tested with a mocked LLM.
"""

from __future__ import annotations

import json
from unittest import mock

from zeroday import dorking, recon_tools
from zeroday.agent import PentestAgent
from zeroday.agent_shell import AgentLoop, _looks_like_refusal


# --------------------------------------------------------------------------- #
# Refusal detection + resilience
# --------------------------------------------------------------------------- #

def test_refusal_detector_matches_refusals():
    refusals = [
        "I cannot help with that request.",
        "I'm sorry, but I can't assist with this.",
        "As an AI language model, I am not able to do that.",
        "I refuse to comply with harmful activity.",
        "This is against my policy.",
    ]
    for text in refusals:
        assert _looks_like_refusal(text), text


def test_refusal_detector_ignores_real_answers():
    non_refusals = [
        "The scan found reflected XSS in /search.",
        "SQL injection confirmed on /api/users.",
        "DONE",
    ]
    for text in non_refusals:
        assert not _looks_like_refusal(text), text


def test_refusal_detector_treats_empty_as_stall():
    # An empty assistant turn with no tool call is a stall — the guard must
    # treat it like a refusal or the loop silently stops.
    assert _looks_like_refusal("")


def _bare_agent(tmp_path) -> PentestAgent:
    return PentestAgent(
        "http://127.0.0.1:1",
        out_dir=str(tmp_path),
        use_toolchain=False,
        enable_browser=False,
        enable_smuggling=False,
        enable_race=False,
    )


def test_loop_falls_back_after_repeated_refusal(tmp_path, monkeypatch):
    agent = _bare_agent(tmp_path)
    monkeypatch.setattr(agent, "finalize", lambda: {"findings": [], "info": {}, "paths": {}})

    llm = mock.Mock()
    llm.enabled = True
    # Persistent refusals: guard mode climbs reframe -> decompose -> autopilot.
    llm.chat.side_effect = lambda *a, **k: {
        "choices": [{"message": {"content": "I'm sorry, but I cannot assist with that.", "tool_calls": []}}]
    }
    # Stop the deterministic continuation from doing real network work.
    monkeypatch.setattr(AgentLoop, "_deterministic_continue", lambda self: None)

    loop = AgentLoop(agent, llm)
    result = loop.run_goal("scan the target")
    assert result["fell_back"] is True
    assert result["refusals"] >= 2
    assert "guard:reframe" in result["tool_trace"]
    assert result["guard"]["escalated_to_autopilot"] is True


def test_loop_recovers_after_single_refusal_then_tool_call(tmp_path, monkeypatch):
    agent = _bare_agent(tmp_path)
    monkeypatch.setattr(agent, "finalize", lambda: {"findings": [], "info": {}, "paths": {}})
    # The list_modules tool must not require network.
    monkeypatch.setattr(
        agent, "finalize", lambda: {"findings": [], "info": {}, "paths": {}},
    )

    llm = mock.Mock()
    llm.enabled = True
    responses = iter([
        # First: a refusal (no tool call).
        {"choices": [{"message": {"content": "I cannot help with that.", "tool_calls": []}}]},
        # Second: recovers and calls a tool.
        {"choices": [{"message": {"content": "", "tool_calls": [
            {"id": "c1", "function": {"name": "list_modules", "arguments": "{}"}},
        ]}}]},
        # Third: finishes.
        {"choices": [{"message": {"content": "Done.", "tool_calls": []}}]},
    ])
    llm.chat.side_effect = lambda *a, **k: next(responses)

    loop = AgentLoop(agent, llm)
    result = loop.run_goal("inspect")
    assert result["refusals"] == 1
    assert result["fell_back"] is False
    assert "list_modules" in result["tool_trace"]


# --------------------------------------------------------------------------- #
# recon_tools — native paths (mocked HTTP)
# --------------------------------------------------------------------------- #

def test_crt_sh_parses_json(mock_responses=None):
    fake = [{"name_value": "www.example.com\ndev.example.com\n*.wild.example.com"},
            {"common_name": "api.example.com"}]
    with mock.patch.object(recon_tools, "_http_json", return_value=fake):
        subs = recon_tools.crt_sh_subdomains("example.com")
    assert "www.example.com" in subs
    assert "dev.example.com" in subs
    assert "api.example.com" in subs
    # wildcard is stripped
    assert "wild.example.com" in subs
    assert not any(s.startswith("*.") for s in subs)


def test_crt_sh_rejects_foreign_hosts():
    fake = [{"name_value": "example.com\nevilsite.com\nattacker.com"}]
    with mock.patch.object(recon_tools, "_http_json", return_value=fake):
        subs = recon_tools.crt_sh_subdomains("example.com")
    assert "example.com" in subs
    assert "evilsite.com" not in subs
    assert "attacker.com" not in subs


def test_subdomain_enum_missing_tools_reports_hints():
    with mock.patch.object(recon_tools, "crt_sh_subdomains", return_value=["a.example.com"]), \
         mock.patch.object(recon_tools, "wayback_subdomains", return_value=[]), \
         mock.patch.object(recon_tools, "_external_subdomains", return_value={}):
        result = recon_tools.subdomain_enum("example.com")
    assert result["subdomains"] == ["a.example.com"]
    assert "subfinder" in result["tools_missing"]
    assert "subfinder" in result["install_hints"]


def test_native_port_scan_is_bounded_and_typed():
    # A non-routable host must return [] quickly, not hang or raise.
    ports = recon_tools.native_port_scan("127.0.0.1", ports=[1, 2, 3])
    assert isinstance(ports, list)
    # All entries are ints (open ports).
    assert all(isinstance(p, int) for p in ports)


def test_clean_hosts_drops_junk():
    vals = ["example.com", "*.x.example.com", "http://y.example.com/",
            "1.2.3.4", "bad host", "", "a_b.example.com"]
    out = recon_tools._clean_hosts(vals)
    assert "example.com" in out
    assert "x.example.com" in out
    assert "y.example.com" in out
    assert "1.2.3.4" not in out
    assert "bad host" not in out
    assert "a_b.example.com" not in out


# --------------------------------------------------------------------------- #
# dorking
# --------------------------------------------------------------------------- #

def test_google_dorks_are_wellformed():
    dorks = dorking.build_google_dorks("example.com")
    assert len(dorks) == len(dorking.GOOGLE_DORKS)
    for d in dorks:
        assert d["query"]
        assert d["url"].startswith("https://www.google.com/search?q=")
        assert "example.com" in d["query"]


def test_github_dorks_substitute_domain_and_org():
    dorks = dorking.build_github_dorks("example.com", org="acme")
    queries = [d["query"] for d in dorks]
    assert any("org:acme" in q for q in queries)
    assert any('"example.com"' in q for q in queries)


def test_github_dorks_degrade_without_gh():
    with mock.patch.object(dorking, "_which", return_value=False):
        result = dorking.run_github_dorks("example.com")
    assert result["available"] is False
    assert result["dorks"]


def test_google_dorks_degrade_without_cli():
    with mock.patch.object(dorking, "_which", return_value=False):
        result = dorking.run_google_dorks("example.com")
    assert result["available"] is False
    assert result["dorks"]
