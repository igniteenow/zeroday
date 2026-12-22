"""Tests for the iterative-loop, proof, and coverage enhancements.

Pure-logic tests only (no network, no timing): the agentic loop's coverage
sweep, per-finding PoC generation, finding de-duplication, and deterministic
pivot derivation.
"""

from zeroday.agent import PentestAgent
from zeroday.attack import module_names
from zeroday.engine import DecisionEngine, ReasoningEngine
from zeroday.findings import Evidence, Finding, build_poc


def _finding(title, endpoint="http://x/", confidence="confirmed") -> Finding:
    return Finding(
        title=title,
        severity="high",
        category="xss",
        endpoint=endpoint,
        description="d",
        remediation="r",
        evidence=Evidence(method="GET", url=endpoint, status=200),
        confidence=confidence,
    )


def test_plan_covers_every_registered_module():
    """No attack module may be silently skipped because no hypothesis fired."""
    plan = DecisionEngine().plan([])
    planned = {s.module for s in plan}
    assert set(module_names()) <= planned, f"missing: {set(module_names()) - planned}"


def test_build_poc_get():
    ev = Evidence(method="GET", url="http://x/?a=1", status=200)
    poc = build_poc(ev, "http://x/")
    assert "curl" in poc
    assert "http://x/?a=1" in poc


def test_build_poc_post_json():
    ev = Evidence(method="POST", url="http://x/a", request_body='{"a": 1}', status=200)
    poc = build_poc(ev, "http://x/")
    assert "-X POST" in poc
    assert '{"a": 1}' in poc


def test_dedupe_keeps_confirmed_over_suspected():
    suspected = _finding("same", "http://x/p", confidence="suspected")
    confirmed = _finding("same", "http://x/p", confidence="confirmed")
    out = PentestAgent._dedupe([suspected, confirmed])
    assert len(out) == 1
    assert out[0].confidence == "confirmed"


def test_dedupe_drops_exact_duplicate():
    a = _finding("dup", "http://x/p")
    b = _finding("dup", "http://x/p")
    assert len(PentestAgent._dedupe([a, b])) == 1


def test_deterministic_pivots_grounded_in_findings():
    r = ReasoningEngine()  # no LLM -> deterministic path
    info = {
        "surface": [{"method": "POST", "path": "/login", "params": ["user", "password"]}],
        "endpoints": ["/api/v1/users/1", "/admin"],
    }
    findings = [_finding("Administrative interface accessible without authentication")]
    pivots = r.pivot(info, "http://x", findings)
    classes = {p.attack_class for p in pivots}
    assert "sqli" in classes
    assert "idor" in classes
    assert "admin_access" in classes
