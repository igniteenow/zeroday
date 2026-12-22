"""Integration tests: scope gate on agent egress, SAST tool, run_tool adapter.

The scope gate is zeroday's answer to ARTEX's fatal flaw — scope enforced on
the actual commands/requests the agent runs, not just on planner records.
"""

from __future__ import annotations

import json

from zeroday.agent import PentestAgent
from zeroday.agent_shell import ToolExecutor


def _executor(tmp_path, target="http://127.0.0.1:1") -> ToolExecutor:
    agent = PentestAgent(
        target, out_dir=str(tmp_path), use_toolchain=False,
        enable_browser=False, enable_smuggling=False, enable_race=False,
    )
    return ToolExecutor(agent)


def test_scope_gate_blocks_out_of_scope_command(tmp_path):
    ex = _executor(tmp_path)
    out = json.loads(ex.call("run_command",
                             {"command": "curl http://169.254.169.254/latest/meta-data/"}))
    assert out["blocked"] is True
    assert "scope gate" in out["error"]
    # Nothing was recorded to command_history — the process never existed.
    assert ex.command_history == []
    # The block is visible in engagement state for the report.
    assert ex.agent.info["scope_blocks"]


def test_scope_gate_allows_in_scope_command(tmp_path):
    ex = _executor(tmp_path)
    out = json.loads(ex.call("run_command", {"command": "echo in-scope-canary"}))
    assert out["exit"] == 0
    assert "in-scope-canary" in out["stdout"]


def test_scope_gate_blocks_out_of_scope_host_header(tmp_path):
    ex = _executor(tmp_path)
    out = json.loads(ex.call("send_request", {
        "path": "/", "headers": {"Host": "evil.example"}}))
    assert out["blocked"] is True


def test_audit_source_tool_runs_on_tree(tmp_path):
    src = tmp_path / "app"
    src.mkdir()
    (src / "app.py").write_text(
        "import os\npassword = 'hunter2'\nos.system('ping ' + host)\n",
        encoding="utf-8")
    ex = _executor(tmp_path)
    out = json.loads(ex.call("audit_source", {"path": str(src)}))
    assert out["total_findings"] >= 1
    assert "sast" in ex.agent.info
    assert out["summary"]["critical"] + out["summary"]["high"] >= 1


def test_audit_source_tool_rejects_missing_path(tmp_path):
    ex = _executor(tmp_path)
    out = json.loads(ex.call("audit_source", {"path": str(tmp_path / "nope")}))
    assert "error" in out


def test_run_tool_unknown_adapter(tmp_path):
    ex = _executor(tmp_path)
    out = json.loads(ex.call("run_tool", {"name": "nmap9000"}))
    assert "error" in out
    assert "available" in out


def test_run_tool_missing_binary(tmp_path, monkeypatch):
    import shutil
    monkeypatch.setattr(shutil, "which", lambda _b: None)
    ex = _executor(tmp_path)
    out = json.loads(ex.call("run_tool", {"name": "nuclei"}))
    assert "not installed" in out["error"]
    assert out["available_on_host"] == []
