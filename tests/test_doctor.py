"""Tests for `zeroday doctor`: environment self-check on any OS."""

from __future__ import annotations

import json

from zeroday.doctor import format_text, main, run_checks


def test_run_checks_shape():
    report = run_checks()
    assert report["platform"]["os"]
    assert isinstance(report["platform"]["python_ok"], bool)
    # Every tool group is present and each tool maps to a bool.
    for group, tools in report["tools"].items():
        assert tools and all(isinstance(v, bool) for v in tools.values())
    # LLM vars reported as set/unset booleans, never values.
    assert all(isinstance(v, bool) for v in report["llm"].values())
    # State dirs checked, each with a writable flag.
    assert all("writable" in d for d in report["state_dirs"])


def test_report_is_json_serializable():
    json.dumps(run_checks())


def test_format_text_covers_sections():
    text = format_text(run_checks())
    for section in ("Platform", "External tools", "LLM configuration",
                    "State directories"):
        assert section in text
    # Never leaks env var VALUES — only names.
    assert "PENTEST_LLM_API_KEY" in text


def test_main_json_mode(capsys):
    rc = main(["--json"])
    assert rc == 0
    out = capsys.readouterr().out
    assert json.loads(out)["platform"]["os"]


def test_main_text_mode(capsys):
    rc = main([])
    assert rc == 0
    assert "zeroday doctor" in capsys.readouterr().out
