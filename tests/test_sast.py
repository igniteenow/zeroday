"""Tests for zeroday.sast — the static audit (SAST) engine.

Stdlib + pytest only, no network access.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import types

import pytest

from zeroday import sast


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture()
def py_vuln(tmp_path):
    f = tmp_path / "app.py"
    f.write_text(
        "import os, sqlite3, pickle, requests, subprocess, yaml\n"
        "password = \"hunter2secret\"\n"
        "def run(user):\n"
        "    eval(user)\n"
        "    os.system('ping ' + user)\n"
        "    subprocess.run(user, shell=True)\n"
        "    pickle.loads(user)\n"
        "    data = yaml.load(user)\n"
        "    conn = sqlite3.connect('x.db')\n"
        "    conn.execute(f\"SELECT * FROM users WHERE id = {user}\")\n"
        "    requests.get('https://x', verify=False)\n"
        "    open(request.args.get('filepath'))\n"
        "app.run(debug=True)\n"
    )
    return f


@pytest.fixture()
def js_vuln(tmp_path):
    f = tmp_path / "app.js"
    f.write_text(
        "const { exec } = require('child_process');\n"
        "eval(req.body.q);\n"
        "const f = new Function('x', 'return x');\n"
        "document.write(user);\n"
        "el.innerHTML = userData;\n"
        "child_process.exec('ls ' + name);\n"
        "jwt.verify(tok, 'supersecret');\n"
        "app.use(cors({origin: '*', credentials: true}));\n"
    )
    return f


@pytest.fixture()
def php_vuln(tmp_path):
    f = tmp_path / "index.php"
    f.write_text(
        "<?php\n"
        "$q = \"SELECT * FROM users WHERE id = \" . $_GET['id'];\n"
        "system($_GET['cmd']);\n"
        "$d = unserialize($_COOKIE['data']);\n"
        "move_uploaded_file($t, $d);\n"
        "?>\n"
    )
    return f


# ---------------------------------------------------------------------------
# Rule table introspection
# ---------------------------------------------------------------------------


def test_rule_tables_are_compiled_and_disjoint():
    assert sast.SECRETS_RULES, "expected secrets rules"
    assert sast.SINK_RULES, "expected sink rules"
    secret_ids = {r["id"] for r in sast.SECRETS_RULES}
    sink_ids = {r["id"] for r in sast.SINK_RULES}
    assert not (secret_ids & sink_ids)
    for rule in sast.SECRETS_RULES + sast.SINK_RULES:
        assert hasattr(rule["pattern"], "search"), "pattern must be compiled"
        assert rule["severity"] in {"critical", "high", "medium", "low", "info"}
        assert 0 <= rule["confidence"] <= 100
        assert rule["cwe"].startswith("CWE-")


# ---------------------------------------------------------------------------
# Python sink detection
# ---------------------------------------------------------------------------


def test_python_sinks_fire_with_lines_and_severity(py_vuln, tmp_path):
    findings = sast.audit_source(str(tmp_path))
    by_rule = {}
    for f in findings:
        by_rule.setdefault(f["rule"], []).append(f)

    assert "py_eval" in by_rule
    assert by_rule["py_eval"][0]["line"] == 4
    assert by_rule["py_eval"][0]["severity"] == "high"
    assert "py_os_system" in by_rule
    assert "py_subprocess_shell" in by_rule
    assert "py_pickle_loads" in by_rule
    assert "py_yaml_load_unsafe" in by_rule
    assert "py_sql_concat" in by_rule
    assert by_rule["py_sql_concat"][0]["line"] == 10
    assert "py_requests_no_verify" in by_rule
    assert "py_debug_true" in by_rule

    for f in findings:
        assert f["file"] == "app.py"
        assert f["language"] == "python"
        assert f["id"].startswith(f["rule"] + "::")
        assert len(f["evidence"]) <= 201


def test_yaml_load_with_safeloader_not_flagged(tmp_path):
    (tmp_path / "safe.py").write_text(
        "import yaml\ndata = yaml.load(doc, Loader=yaml.SafeLoader)\n"
    )
    findings = sast.audit_source(str(tmp_path))
    assert not any(f["rule"] == "py_yaml_load_unsafe" for f in findings)


def test_secret_assignment_detected(py_vuln, tmp_path):
    findings = sast.audit_source(str(tmp_path))
    secrets = [f for f in findings if f["rule"] == "secret_generic_assignment"]
    assert secrets
    assert secrets[0]["line"] == 2
    assert secrets[0]["severity"] == "high"


def test_aws_key_and_db_url_secrets(tmp_path):
    (tmp_path / "conf.py").write_text(
        "AWS_KEY = 'AKIAIOSFODNN7EXAMPLE'\n"
        "DB = 'postgres://user:passw0rd@db.internal:5432/app'\n"
    )
    findings = sast.audit_source(str(tmp_path))
    rules = {f["rule"] for f in findings}
    assert "secret_aws_access_key" in rules
    assert "secret_db_url_creds" in rules
    crit = [f for f in findings if f["severity"] == "critical"]
    assert len(crit) >= 2


# ---------------------------------------------------------------------------
# JS / PHP sinks
# ---------------------------------------------------------------------------


def test_javascript_sinks(js_vuln, tmp_path):
    findings = sast.audit_source(str(tmp_path))
    rules = {f["rule"] for f in findings}
    assert {
        "js_eval",
        "js_new_function",
        "js_document_write",
        "js_innerhtml_var",
        "js_child_process_exec",
        "js_jwt_hardcoded_secret",
        "js_cors_wildcard_credentials",
    } <= rules
    cors = [f for f in findings if f["rule"] == "js_cors_wildcard_credentials"]
    assert cors[0]["line"] == 8
    assert cors[0]["severity"] == "high"


def test_php_sinks(php_vuln, tmp_path):
    findings = sast.audit_source(str(tmp_path))
    rules = {f["rule"] for f in findings}
    assert {
        "php_sql_concat",
        "php_cmd_exec",
        "php_unserialize",
        "php_move_uploaded_file",
    } <= rules
    sql = [f for f in findings if f["rule"] == "php_sql_concat"]
    assert sql[0]["line"] == 2
    assert sql[0]["severity"] == "high"


# ---------------------------------------------------------------------------
# Skip dirs / file handling
# ---------------------------------------------------------------------------


def test_skip_dirs_are_skipped(tmp_path):
    for d in ("node_modules", ".git", ".venv", "dist", "build", "__pycache__", ".next", "target"):
        sub = tmp_path / d
        sub.mkdir()
        (sub / "evil.py").write_text("eval(user)\n")
    (tmp_path / "ok.py").write_text("eval(user)\n")
    findings = sast.audit_source(str(tmp_path))
    files = {f["file"] for f in findings}
    assert files == {"ok.py"}


def test_oversized_and_binary_files_skipped(tmp_path):
    big = tmp_path / "big.py"
    big.write_text("eval(user)\n" + ("# pad\n" * 200_000))
    (tmp_path / "bin.py").write_bytes(b"\x00\x01\x02eval(user)\x00")
    findings = sast.audit_source(str(tmp_path), max_file_bytes=4096)
    assert findings == []


def test_missing_path_returns_empty(tmp_path):
    assert sast.audit_source(str(tmp_path / "nope")) == []


def test_todo_marker_info(tmp_path):
    (tmp_path / "x.py").write_text("# TODO: fix auth bypass\n")
    findings = sast.audit_source(str(tmp_path))
    todo = [f for f in findings if f["rule"] == "x_todo_marker"]
    assert todo
    assert todo[0]["severity"] == "info"


# ---------------------------------------------------------------------------
# Hypotheses
# ---------------------------------------------------------------------------


def test_to_hypotheses_maps_sqli(tmp_path):
    (tmp_path / "db.py").write_text(
        "import sqlite3\n"
        "def f(uid):\n"
        "    conn.execute(f\"SELECT * FROM t WHERE id = {uid}\")\n"
    )
    findings = sast.audit_source(str(tmp_path))
    hints = sast.to_hypotheses(findings)
    sqli = [h for h in hints if h["attack"] == "sqli"]
    assert sqli
    assert sqli[0]["endpoint_guess"] == "/"
    assert sqli[0]["param_guess"] == "id"
    assert sqli[0]["source_file"] == "db.py"
    assert sqli[0]["rule"] == "py_sql_concat"


def test_to_hypotheses_debug_route(tmp_path):
    (tmp_path / "app.py").write_text("app.run(debug=True)\n")
    hints = sast.to_hypotheses(sast.audit_source(str(tmp_path)))
    admin = [h for h in hints if h["attack"] == "admin_access"]
    assert admin
    assert admin[0]["endpoint_guess"] == "/console"


def test_to_hypotheses_eval_maps_to_injection(py_vuln, tmp_path):
    hints = sast.to_hypotheses(sast.audit_source(str(tmp_path)))
    attacks = {h["attack"] for h in hints}
    assert "command_injection" in attacks
    assert "ssti" in attacks


def test_to_hypotheses_empty():
    assert sast.to_hypotheses([]) == []
    assert sast.to_hypotheses([{"rule": "x_todo_marker"}]) == []


# ---------------------------------------------------------------------------
# run_semgrep
# ---------------------------------------------------------------------------


def test_run_semgrep_absent(monkeypatch, tmp_path):
    monkeypatch.setattr(shutil, "which", lambda _name: None)
    assert sast.run_semgrep(str(tmp_path)) == []


def test_run_semgrep_parses_json(monkeypatch, tmp_path):
    monkeypatch.setattr(shutil, "which", lambda _name: "/usr/bin/semgrep")
    payload = {
        "results": [
            {
                "check_id": "python.lang.security.audit.eval-detected",
                "path": "app.py",
                "start": {"line": 7},
                "extra": {
                    "message": "Detected the use of eval().",
                    "severity": "ERROR",
                    "metadata": {"cwe": ["CWE-95: Improper Neutralization"]},
                },
            },
            {
                "check_id": "generic.secrets.gitleaks.aws",
                "path": "conf.py",
                "start": {"line": 1},
                "extra": {
                    "message": "AWS key detected",
                    "severity": "WARNING",
                    "metadata": {"cwe": "CWE-798"},
                },
            },
        ]
    }

    def fake_run(cmd, capture_output, text, timeout):
        assert cmd[:4] == ["semgrep", "--config", "auto", "--json"]
        return types.SimpleNamespace(stdout=json.dumps(payload), returncode=0)

    monkeypatch.setattr(subprocess, "run", fake_run)
    findings = sast.run_semgrep(str(tmp_path))
    assert len(findings) == 2
    first = findings[0]
    assert first["severity"] == "high"  # ERROR -> high
    assert first["file"] == "app.py"
    assert first["line"] == 7
    assert first["cwe"].startswith("CWE-95")
    assert first["language"] == "python"
    assert first["rule"].startswith("semgrep:")
    assert findings[1]["severity"] == "medium"  # WARNING -> medium


def test_run_semgrep_bad_json_never_raises(monkeypatch, tmp_path):
    monkeypatch.setattr(shutil, "which", lambda _name: "/usr/bin/semgrep")
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **k: types.SimpleNamespace(stdout="not-json", returncode=1),
    )
    assert sast.run_semgrep(str(tmp_path)) == []


def test_run_semgrep_exception_never_raises(monkeypatch, tmp_path):
    monkeypatch.setattr(shutil, "which", lambda _name: "/usr/bin/semgrep")

    def boom(*a, **k):
        raise RuntimeError("kaput")

    monkeypatch.setattr(subprocess, "run", boom)
    assert sast.run_semgrep(str(tmp_path)) == []


# ---------------------------------------------------------------------------
# summarize
# ---------------------------------------------------------------------------


def test_summarize_counts():
    findings = [
        {"severity": "critical"},
        {"severity": "critical"},
        {"severity": "high"},
        {"severity": "info"},
        {"severity": "weird"},  # unknown -> info bucket
    ]
    summary = sast.summarize(findings)
    assert summary["critical"] == 2
    assert summary["high"] == 1
    assert summary["info"] == 2
    assert summary["medium"] == 0
    assert summary["total"] == 5


def test_summarize_empty():
    summary = sast.summarize([])
    assert summary["total"] == 0
    assert all(v == 0 for k, v in summary.items())


def test_findings_are_json_serializable(py_vuln, js_vuln, php_vuln, tmp_path):
    findings = sast.audit_source(str(tmp_path))
    assert findings
    json.dumps(findings)
    json.dumps(sast.summarize(findings))
    json.dumps(sast.to_hypotheses(findings))
