"""Tests for the 24/7 watch daemon: interval parsing, cycle diffing,
state durability, crash resilience, and the bounded loop."""

from __future__ import annotations

import json
from unittest import mock

from zeroday.daemon import WatchDaemon, _slug, diff_cycles, parse_interval
from zeroday.findings import Evidence, Finding


def _finding(title, endpoint, severity="high"):
    return Finding(
        title=title, severity=severity, category="c",
        endpoint=endpoint, description="d", remediation="r",
        evidence=Evidence(method="GET", url=endpoint, status=200),
    )


# --------------------------------------------------------------------------- #
# Interval parsing
# --------------------------------------------------------------------------- #

def test_parse_interval():
    assert parse_interval("30m") == 1800.0
    assert parse_interval("1h") == 3600.0
    assert parse_interval("24h") == 86400.0
    assert parse_interval("daily") == 86400.0
    assert parse_interval("90") == 90.0


def test_parse_interval_rejects_garbage():
    import pytest
    with pytest.raises(ValueError):
        parse_interval("soon")


# --------------------------------------------------------------------------- #
# Diffing
# --------------------------------------------------------------------------- #

def test_diff_cycles_new_resolved_drift():
    prev_f = {"SQLi :: /a": "critical", "XSS :: /b": "high"}
    cur_f = {"XSS :: /b": "high", "IDOR :: /c": "high"}
    diff = diff_cycles(prev_f, cur_f, ["/a", "/b"], ["/b", "/c"])
    assert [n["finding"] for n in diff["new_findings"]] == ["IDOR :: /c"]
    assert [r["finding"] for r in diff["resolved_findings"]] == ["SQLi :: /a"]
    assert diff["endpoints_added"] == ["/c"]
    assert diff["endpoints_removed"] == ["/a"]
    assert diff["counts"] == {"new": 1, "resolved": 1, "unchanged": 1}


# --------------------------------------------------------------------------- #
# Daemon cycles (agent mocked — no network)
# --------------------------------------------------------------------------- #

def _mock_agent_run(findings, endpoints):
    return {"findings": findings, "info": {"endpoints": endpoints},
            "paths": {"json": "x.json"}}


def test_cycle_persists_state_and_diffs(tmp_path, monkeypatch):
    d = WatchDaemon("http://t", interval_s=0, state_dir=str(tmp_path))
    run1 = _mock_agent_run([_finding("SQLi", "http://t/a")], ["/a"])
    monkeypatch.setattr("zeroday.daemon.PentestAgent.run",
                        lambda self: run1)
    out1 = d.run_cycle()
    assert out1["ok"] and out1["findings"] == 1
    assert out1["diff"]["counts"]["new"] == 1  # everything is new on cycle 1

    # Second cycle: same findings -> nothing new, nothing resolved.
    out2 = d.run_cycle()
    assert out2["diff"]["counts"] == {"new": 0, "resolved": 0, "unchanged": 1}

    # A fresh daemon on the same state dir resumes the diff (durability).
    run3 = _mock_agent_run([_finding("IDOR", "http://t/b")], ["/a", "/b"])
    monkeypatch.setattr("zeroday.daemon.PentestAgent.run",
                        lambda self: run3)
    d2 = WatchDaemon("http://t", interval_s=0, state_dir=str(tmp_path))
    out3 = d2.run_cycle()
    assert out3["diff"]["counts"]["new"] == 1
    assert out3["diff"]["counts"]["resolved"] == 1
    assert out3["diff"]["endpoints_added"] == ["/b"]

    # State file is real JSON on disk.
    state = json.loads((tmp_path / _slug("http://t") / "state.json")
                       .read_text(encoding="utf-8"))
    assert state["cycles"] == 3


def test_crashed_cycle_does_not_kill_the_daemon(tmp_path, monkeypatch):
    d = WatchDaemon("http://t", interval_s=0, state_dir=str(tmp_path))

    def boom(self):
        raise RuntimeError("target vanished mid-scan")

    monkeypatch.setattr("zeroday.daemon.PentestAgent.run", boom)
    out = d.run_cycle()
    assert out["ok"] is False
    assert "target vanished" in out["error"]
    # The error is recorded in durable state for the next operator look.
    state = json.loads((tmp_path / _slug("http://t") / "state.json")
                       .read_text(encoding="utf-8"))
    assert state["last_error"]["ok"] is False


def test_run_forever_respects_max_cycles(tmp_path, monkeypatch):
    d = WatchDaemon("http://t", interval_s=0, state_dir=str(tmp_path))
    monkeypatch.setattr("zeroday.daemon.PentestAgent.run",
                        lambda self: _mock_agent_run([], []))
    summary = d.run_forever(max_cycles=3)
    assert len(summary["cycles"]) == 3
    assert summary["stopped_by"] == "max_cycles"
