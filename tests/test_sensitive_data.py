"""Sensitive-data exposure module tests.

RED first: strict confirmations only — secrets/PII/backup dumps must be real
and redacted/example values and SPA shells must stay quiet.
"""

from __future__ import annotations

from types import SimpleNamespace

import json
import pytest

from zeroday.attack import AttackContext
from zeroday.attacks.sensitive import SensitiveDataExposure, analyze_body


class FakeResp:
    def __init__(self, url: str, text: str, status: int = 200, headers: dict | None = None) -> None:
        self.url = url
        self.text = text
        self.status_code = status
        self.headers = headers or {"Content-Type": "application/json"}

    def json(self):
        import json

        return json.loads(self.text)


class FakeClient:
    def __init__(self, base: str, mapping: dict[str, FakeResp]) -> None:
        self.base_url = base
        self.rate_limit = 0.0
        self.timeout = 1.0
        self.verify_tls = False
        self.transcript = []
        self._mapping = mapping

    def get(self, url: str, **kw):
        return self._mapping.get(url)


def _ctx(client: FakeClient, endpoints: list[str]) -> AttackContext:
    return AttackContext(
        client=client,
        surface=[],
        endpoints=endpoints,
        info={},
        target=client.base_url,
    )


def test_secret_assignment_confirmed_and_redacted_ignored():
    hits = analyze_body(
        "/api/config", 200,
        '{"db_password": "Sup3rSecret123"}',
        {"Content-Type": "application/json"},
    )
    assert hits
    assert hits[0]["kind"] == "secret"
    assert hits[0]["confidence"] == "confirmed"

    assert analyze_body(
        "/api/config", 200,
        '{"db_password": "«redacted»"}',
        {"Content-Type": "application/json"},
    ) == []


def test_pii_requires_multiple_records_or_role():
    two = analyze_body(
        "/api/v1/users", 200,
        '{"data":[{"email":"alice@example.com"},{"email":"bob@example.com"}]}',
        {"Content-Type": "application/json"},
    )
    assert two and two[0]["kind"] == "pii" and two[0]["confidence"] == "confirmed"

    one = analyze_body(
        "/api/v1/users", 200,
        '{"data":[{"email":"alice@example.com"}]}',
        {"Content-Type": "application/json"},
    )
    assert one == []

    role = analyze_body(
        "/api/v1/users", 200,
        '{"data":[{"email":"alice@example.com","role":"admin"}]}',
        {"Content-Type": "application/json"},
    )
    assert role and role[0]["kind"] == "pii" and role[0]["confidence"] == "confirmed"


def test_backup_sql_dump_is_confirmed():
    hits = analyze_body(
        "/backup.sql", 200,
        "CREATE TABLE users (id INTEGER, email TEXT);\nINSERT INTO users VALUES (1, 'a@x.com');",
        {"Content-Type": "text/plain"},
    )
    assert hits and hits[0]["kind"] == "backup"
    assert hits[0]["confidence"] == "confirmed"


def test_pii_ignores_challenge_metadata_descriptions():
    body = json.dumps({"status": "success", "data": [
        {"id": 1, "key": "x", "name": "Challenge", "description": "Contact alice@example.com or bob@example.com in hints"},
        {"id": 2, "key": "y", "name": "Other", "description": "More public text"},
    ]})
    assert analyze_body("/api/Challenges", 200, body, {"Content-Type": "application/json"}) == []


def test_pii_feedback_userid_context_confirmed():
    body = json.dumps({"status": "success", "data": [
        {"UserId": 1, "comment": "mail me at alice@example.com"},
        {"UserId": 2, "comment": "or bob@example.com"},
    ]})
    hits = analyze_body("/api/Feedbacks", 200, body, {"Content-Type": "application/json"})
    assert hits and hits[0]["kind"] == "pii" and hits[0]["confidence"] == "confirmed"


def test_ftp_listing_backup_confidential_js_creds_and_api_key():
    listing = """<html><body><h1>Index of /ftp</h1><a href="package.json.bak">package.json.bak</a>
    <a href="coupons_2013.md.bak">coupons_2013.md.bak</a><a href="acquisitions.md">acquisitions.md</a></body></html>"""
    hits = analyze_body("/ftp", 200, listing, {"Content-Type": "text/html"})
    assert hits and hits[0]["kind"] == "directory-listing" and hits[0]["confidence"] == "confirmed"

    pkg = analyze_body("/ftp/package.json.bak", 200, '{"name":"juice-shop","version":"1.0.0"}',
                       {"Content-Type": "application/json"})
    assert pkg and pkg[0]["kind"] == "backup" and pkg[0]["confidence"] == "confirmed"

    acq = analyze_body("/ftp/acquisitions.md", 200,
                       "# Planned Acquisitions\n> This document is confidential! Do not distribute!",
                       {"Content-Type": "text/markdown"})
    assert acq and acq[0]["kind"] == "confidential" and acq[0]["confidence"] == "confirmed"

    js = ("public testingUsername = 'testing@juice-sh.op'; "
          "public testingPassword = 'IamUsedForTesting';")
    creds = analyze_body("/main.js", 200, js, {"Content-Type": "text/javascript"})
    assert creds and creds[0]["kind"] == "exposed-credentials" and creds[0]["confidence"] == "confirmed"

    leak = json.dumps({"status": "success", "data": [
        {"UserId": 1, "comment": "api key 6PPi37DBxP4lDwlriuaxP15HaDJpsUXY5TspVmie please fix"}
    ]})
    key = analyze_body("/api/Feedbacks", 200, leak, {"Content-Type": "application/json"})
    assert key and key[0]["kind"] == "leaked-api-key" and key[0]["confidence"] == "confirmed"


def test_ftp_listing_accepts_unprefixed_path():
    listing = """<html><body><h1>Index of /ftp</h1><a href="package.json.bak">package.json.bak</a>
    <a href="coupons_2013.md.bak">coupons_2013.md.bak</a><a href="acquisitions.md">acquisitions.md</a></body></html>"""
    hits = analyze_body("ftp/", 200, listing, {"Content-Type": "text/html"})
    assert hits and hits[0]["kind"] == "directory-listing"


def test_js_creds_ignore_decoy_password_assignments():
    js = ("password=''; var x={password:null}; "
          "public testingUsername = 'testing@juice-sh.op'; "
          "public testingPassword = 'IamUsedForTesting';")
    hits = analyze_body("/main.js", 200, js, {"Content-Type": "text/javascript"})
    assert hits and hits[0]["kind"] == "exposed-credentials"


def test_js_creds_ignore_redacted_decoy_password():
    js = ("password='«redacted»'; "
          "public testingUsername = 'testing@juice-sh.op'; "
          "public testingPassword = 'IamUsedForTesting';")
    hits = analyze_body("/main.js", 200, js, {"Content-Type": "text/javascript"})
    assert hits and hits[0]["kind"] == "exposed-credentials"


def test_js_creds_backtick_assignments():
    js = "testingUsername=`testing@juice-sh.op`;testingPassword=`IamUsedForTesting`;"
    hits = analyze_body("/main.js", 200, js, {"Content-Type": "text/javascript"})
    assert hits and hits[0]["kind"] == "exposed-credentials"


def test_ftp_listing_juice_live_shape_and_extracts_files():
    from zeroday.attacks.sensitive import extract_listing_files

    listing = """<html><head><title>listing directory /ftp/</title></head><body>
    <a href="package.json.bak">package.json.bak</a>
    <a href="coupons_2013.md.bak">coupons_2013.md.bak</a>
    <a href="acquisitions.md">acquisitions.md</a></body></html>"""
    hits = analyze_body("ftp/", 200, listing, {"Content-Type": "text/html"})
    assert hits and hits[0]["kind"] == "directory-listing"
    assert extract_listing_files(listing) == ["acquisitions.md", "coupons_2013.md.bak", "package.json.bak"]


def test_pii_ignores_masked_emails():
    body = json.dumps({"status": "success", "data": [
        {"UserId": 1, "comment": "masked (***in@juice-sh.op)"},
        {"UserId": 2, "comment": "masked (***ob@juice-sh.op)"},
    ]})
    assert analyze_body("/api/Feedbacks", 200, body, {"Content-Type": "application/json"}) == []


def test_spa_shell_is_not_a_leak():
    shell = "<html><head><title>app</title></head><body>shell</body></html>"
    assert analyze_body("/.env", 200, shell, {"Content-Type": "text/html"}, root_body=shell) == []


def test_module_suppresses_spa_shell_false_positive(monkeypatch):
    base = "http://127.0.0.1:3000"
    shell = "<html>angular-shell</html>"
    resp = FakeResp(base + "/", shell, 200, {"Content-Type": "text/html"})
    client = FakeClient(base, {base + "/": resp, base + "/.env": resp})
    monkeypatch.setattr("zeroday.attacks.sensitive.HttpClient", lambda *a, **k: client)
    module = SensitiveDataExposure  # @register returns the registered instance
    findings = module.run(_ctx(client, ["/.env"]))
    assert findings == []
