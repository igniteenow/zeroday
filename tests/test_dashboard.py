"""Dashboard tests: self-contained ARTEX-style report view.

RED first: dashboard must show proof metrics, findings, frontier, evidence
hashes, and never leak provider key material.
"""

from __future__ import annotations

import json

from zeroday.dashboard import main as dashboard_main, render_dashboard


def _report() -> dict:
    return {
        "target": "http://127.0.0.1:3000",
        "generated": "2026-12-23T00:00:00+00:00",
        "summary": {"critical": 2, "high": 1, "medium": 0, "low": 0, "info": 0},
        "recon": {
            "coverage": {
                "modules_registered": 46,
                "modules_run": 46,
                "stalled_cells": 0,
                "untested_cells": 0,
                "frontier": {"sqli": {"state": "tested"}},
            },
            "verification": {"checked": 3, "downgraded": 0},
            "llm_engines": {"engines": [{"name": "openai", "model": "gpt", "base_url": "https://api"}]},
        },
        "findings": [
            {
                "id": 1,
                "title": "SQL injection",
                "severity": "critical",
                "category": "injection",
                "endpoint": "http://127.0.0.1:3000/rest/products/search?q='",
                "confidence": "confirmed",
                "description": "d",
                "remediation": "r",
                "tags": ["sqli"],
                "poc": "curl -i -s 'http://127.0.0.1:3000/rest/products/search?q=%27'",
                "evidence": {"sha256": "abc123def456"},
            }
        ],
    }


def test_render_dashboard_shows_proof_metrics_and_no_secret_values():
    html = render_dashboard(_report())
    assert "Proof rate" in html
    assert "Coverage frontier" in html
    assert "Evidence SHA" in html
    assert "SQL injection" in html
    assert "abc123def456" in html
    assert "sk-secret" not in html
    assert "PENTEST_LLM_API_KEY" not in html


def test_dashboard_cli_writes_self_contained_html(tmp_path):
    report = tmp_path / "report.json"
    report.write_text(json.dumps(_report()), encoding="utf-8")
    out = tmp_path / "dashboard.html"
    assert dashboard_main([str(report), "--out", str(out)]) == 0
    html = out.read_text(encoding="utf-8")
    assert "<!doctype html>" in html.lower()
    assert "zeroday dashboard" in html.lower()
    assert "SQL injection" in html
