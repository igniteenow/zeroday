"""Presentation layer tests: scorecard content, color discipline (NO_COLOR,
non-TTY), no-repaint guarantee (pure string output, line-based)."""

from __future__ import annotations

from zeroday.findings import Evidence, Finding
from zeroday.ui import paint, scorecard, supports_color


def _finding(sev: str, conf: str = "confirmed", tags=None) -> Finding:
    return Finding(
        title=f"t-{sev}", severity=sev, category="c", endpoint="/e",
        description="d", remediation="r",
        evidence=Evidence(method="GET", url="u", status=200,
                          response_headers={}, response_body="b"),
        confidence=conf, tags=tags or [],
    )


def _result() -> dict:
    return {
        "findings": [_finding("critical"), _finding("high"),
                     _finding("medium", conf="suspected"),
                     _finding("low", tags=["chain-composition"])],
        "info": {
            "duration_s": 61.5, "requests_made": 250,
            "coverage": {"bug_classes": {"_summary": {
                "tested": 10, "classes": 12, "pct": 83.3, "unknown": 2}}},
        },
        "paths": {"json": "r.json"},
    }


def test_scorecard_reports_all_dimensions():
    text = scorecard(_result())
    assert "engagement scorecard" in text
    assert "findings    4" in text
    assert "1 critical · 1 high · 1 medium · 1 low" in text
    assert "proven      3 confirmed" in text
    assert "10/12 bug classes fully tested (83.3%)" in text
    assert "1 multi-bug attack path" in text
    assert "62s · 250 requests" in text
    assert "json: r.json" in text


def test_scorecard_handles_empty_engagement():
    text = scorecard({"findings": [], "info": {}, "paths": {}})
    assert "findings    0" in text
    assert "coverage" not in text  # nothing claimed when nothing measured


def test_color_disabled_without_tty(monkeypatch):
    monkeypatch.setattr("sys.stdout.isatty", lambda: False, raising=False)
    monkeypatch.delenv("NO_COLOR", raising=False)
    assert supports_color() is False
    assert paint("x", "31") == "x"


def test_color_disabled_by_no_color_env(monkeypatch):
    monkeypatch.setenv("NO_COLOR", "1")
    assert supports_color() is False


def test_scorecard_is_line_based_no_cursor_control():
    text = scorecard(_result())
    assert "\x1b[2J" not in text and "\x1b[H" not in text  # no repaints ever
