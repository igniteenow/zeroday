"""Precision + coverage-frontier tests.

RED first: these define the anti-noise contract — engine/module failures must
not masquerade as target findings, stalled modules must be retried once and
recorded in a coverage frontier, and verification is on by default.
"""

from __future__ import annotations

import json

from zeroday.agent import PentestAgent
from zeroday.attack import AttackModule, _REGISTRY, register
from zeroday.cli import build_parser
from zeroday.findings import Evidence, Finding


def _agent(tmp_path) -> PentestAgent:
    return PentestAgent(
        "http://127.0.0.1:1",
        out_dir=str(tmp_path),
        use_toolchain=False,
        enable_browser=False,
        enable_smuggling=False,
        enable_race=False,
    )


def _finding(title: str) -> Finding:
    return Finding(
        title=title,
        severity="low",
        category="test",
        endpoint="http://127.0.0.1:1/",
        description="d",
        remediation="r",
        evidence=Evidence(method="GET", url="http://127.0.0.1:1/", status=200),
        confidence="confirmed",
    )


class _Boom(AttackModule):
    name = "zz_precision_boom"
    description = "always raises"
    category = "test"
    owasp = ["A05"]

    def run(self, ctx):
        raise RuntimeError("boom")


class _Flaky(AttackModule):
    name = "zz_precision_flaky"
    description = "fails once, then recovers"
    category = "test"
    owasp = ["A05"]
    calls = 0

    def run(self, ctx):
        type(self).calls += 1
        if type(self).calls == 1:
            raise RuntimeError("transient")
        return [_finding("recovered")]


def setup_function():
    _Flaky.calls = 0
    for name in (_Boom.name, _Flaky.name):
        _REGISTRY.pop(name, None)


def teardown_function():
    for name in (_Boom.name, _Flaky.name):
        _REGISTRY.pop(name, None)


def test_module_errors_do_not_become_target_findings(tmp_path):
    register(_Boom)
    agent = _agent(tmp_path)
    result = agent.run_modules([_Boom.name])
    assert result == []
    assert agent.findings == []
    ledger = agent.coverage_ledger()
    entry = ledger["run"][_Boom.name]
    assert entry["outcome"] == "stalled"
    assert entry["attempts"] == 2
    assert entry["failed_attempts"] == 2
    assert ledger["frontier"][_Boom.name]["state"] == "stalled"


def test_errored_module_retries_once_and_recovers(tmp_path):
    register(_Flaky)
    agent = _agent(tmp_path)
    result = agent.run_modules([_Flaky.name])
    assert [f.title for f in result] == ["recovered"]
    assert _Flaky.calls == 2
    ledger = agent.coverage_ledger()
    entry = ledger["run"][_Flaky.name]
    assert entry["outcome"] == "reported"
    assert entry["attempts"] == 2
    assert entry["failed_attempts"] == 1
    assert entry["retried"] is True
    assert ledger["frontier"][_Flaky.name]["state"] == "tested"


def test_registered_modules_still_appear_in_frontier_when_not_run(tmp_path):
    agent = _agent(tmp_path)
    ledger = agent.coverage_ledger()
    assert ledger["modules_registered"] > 0
    assert ledger["frontier"]
    assert any(cell["state"] == "untested" for cell in ledger["frontier"].values())


def test_markdown_renders_frontier_and_stalled_cells(tmp_path):
    from zeroday.report import to_markdown

    register(_Boom)
    agent = _agent(tmp_path)
    agent.run_modules([_Boom.name])
    info = {"coverage": agent.coverage_ledger(), "toolchain": {}}
    md = to_markdown(agent.findings, info, agent.target)
    assert "Coverage frontier" in md
    assert "stalled" in md.lower()
    assert "zz_precision_boom" in md


def test_verify_findings_sets_json_content_type(tmp_path, monkeypatch):
    agent = _agent(tmp_path)
    body = '{"email":"robo.weak@robo-test.local","password":"123456"}'
    f = _finding("Weak password policy accepted (confirmed)")
    f.endpoint = "http://127.0.0.1:1/rest/user/login"
    f.evidence.method = "POST"
    f.evidence.url = "http://127.0.0.1:1/rest/user/login"
    f.evidence.request_body = body
    f.evidence.request_headers = {}
    f.evidence.status = 200
    f.evidence.response_body = '{"authentication":{"token":"eyJabc.def.ghi"}}'
    agent.findings = [f]

    calls = {}

    class Resp:
        status_code = 200
        text = f.evidence.response_body

    def fake_request(method, url, headers=None, data=None, **kw):
        calls["headers"] = headers or {}
        calls["data"] = data
        return Resp()

    monkeypatch.setattr("requests.request", fake_request)
    out = agent._verify_findings()
    assert out == {"checked": 1, "downgraded": 0}
    assert calls["headers"]["Content-Type"] == "application/json"


def test_verify_findings_skips_single_use_mutating_probes(tmp_path, monkeypatch):
    agent = _agent(tmp_path)
    f = _finding("Password repeat mismatch accepted (Repetitive Registration)")
    f.tags.append("single-use")
    agent.findings = [f]

    def boom(*a, **k):
        raise AssertionError("single-use probe must not be re-issued")

    monkeypatch.setattr("requests.request", boom)
    assert agent._verify_findings() == {"checked": 0, "downgraded": 0}
    assert f.confidence == "confirmed"


def test_verify_findings_defaults_on_with_opt_out():
    args = build_parser().parse_args(["http://127.0.0.1:1"])
    assert args.verify_findings is True
    args = build_parser().parse_args(["--no-verify-findings", "http://127.0.0.1:1"])
    assert args.verify_findings is False
