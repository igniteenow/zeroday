"""Tests for finisher modules: lore resets, password-change omission,
OAuth-derived passwords, typosquat disclosure, zip-slip legal overwrite,
leet mutation engine, and the app-truth benchmark merge."""

from __future__ import annotations

import json

from zeroday.attack import AttackContext
from zeroday.attacks.finishers import (LoreResetExtended, OAuthDerivedPassword,
                                       PasswordChangeNoCurrent,
                                       TyposquatInformer, ZipSlipLegalFile,
                                       _leet_mutations)
from zeroday.benchmark import score


class FakeResp:
    def __init__(self, url: str, body="", status: int = 200, headers=None) -> None:
        self.url = url
        self.status_code = status
        self.headers = headers or {"Content-Type": "application/json"}
        self.text = body if isinstance(body, str) else json.dumps(body)
        self.cookies = []

    def json(self):
        return json.loads(self.text)


class Rec:
    def __init__(self, url: str, body: str, status: int = 200) -> None:
        self.url = url
        self.response_body = body
        self.status = status


class FakeClient:
    def __init__(self, base: str) -> None:
        self.base_url = base
        self.routes = {}
        self.transcript = []
        self._auth_headers = {}

    def add(self, method: str, url: str, resp: FakeResp) -> None:
        self.routes[(method, url)] = resp

    def get(self, url: str, params=None, **kw):
        if params and params.get("new"):
            return self.routes.get(("GET", url + "?change"))
        return self.routes.get(("GET", url))

    def post(self, url: str, **kw):
        return self.routes.get(("POST", url))


def _ctx(client: FakeClient) -> AttackContext:
    return AttackContext(client=client, surface=[], endpoints=[],
                         info={}, target=client.base_url)


def test_leet_mutations_cover_classic_variants():
    muts = _leet_mutations("snuffles")
    assert "5nuffl35" in muts or "5nuff135" in muts
    assert "snuffles" in muts
    assert len(muts) <= 48


def test_lore_reset_zaya():
    client = FakeClient("http://t.local")
    client.add("POST", "http://t.local/rest/user/reset-password",
               FakeResp("", {"user": {"email": "bjoern@owasp.org"}}, 200))
    findings = LoreResetExtended.run(_ctx(client))
    assert any("bjoern@owasp.org" in f.title for f in findings)


def test_password_change_without_current():
    client = FakeClient("http://t.local")
    client.add("POST", "http://t.local/rest/user/login", FakeResp(
        "", {"authentication": {"token": "bender-token"}}, 200))
    client.add("GET", "http://t.local/rest/user/change-password?change",
               FakeResp("", {"status": "success"}, 200))
    findings = PasswordChangeNoCurrent.run(_ctx(client))
    assert any("WITHOUT current password" in f.title for f in findings)


def test_oauth_derived_password():
    client = FakeClient("http://t.local")
    email = "bjoern.kimminich@googlemail.com"
    client.transcript = [Rec("http://t.local/rest/products/search?q=x",
                             f'{{"email":"{email}"}}')]
    client.add("POST", "http://t.local/rest/user/login", FakeResp(
        "", {"authentication": {"token": "t0k", "umail": email}}, 200))
    findings = OAuthDerivedPassword.run(_ctx(client))
    assert any(email in f.title for f in findings)


def test_typosquat_informer():
    client = FakeClient("http://t.local")
    client.add("GET", "http://t.local/ftp/package.json.bak%2500.md",
               FakeResp("", '{"dependencies": {"epilogue-js": "0.0.1"}}', 200,
                        {"Content-Type": "text/plain"}))
    client.add("GET", "http://t.local/3rdpartylicenses.txt",
               FakeResp("", "ngy-cookie\nMIT", 200, {"Content-Type": "text/plain"}))
    findings = TyposquatInformer.run(_ctx(client))
    names = [f.title for f in findings]
    assert any("epilogue-js" in t for t in names)
    assert any("ngy-cookie" in t for t in names)


def test_zip_slip_legal_overwrite():
    client = FakeClient("http://t.local")
    client._auth_headers = {"Authorization": "Bearer x"}
    calls = {"legal_gets": 0}

    def get(url, **kw):
        if url.endswith("/ftp/legal.md"):
            calls["legal_gets"] += 1
            if calls["legal_gets"] >= 2:
                return FakeResp(url, "zeroday owns this file", 200,
                                {"Content-Type": "text/plain"})
            return FakeResp(url, "original legal text", 200,
                            {"Content-Type": "text/plain"})
        return client.routes.get(("GET", url))

    client.get = get  # type: ignore
    client.add("POST", "http://t.local/file-upload", FakeResp("", {"ok": 1}, 204))
    findings = ZipSlipLegalFile.run(_ctx(client))
    assert any("Legal file overwritten" in f.title for f in findings)


def test_benchmark_app_truth_outranks_mapping():
    findings = [{"title": "nothing matches", "description": "", "endpoint": "",
                 "tags": [], "severity": "info", "confidence": "confirmed"}]
    challenges = [{"key": "someChallenge", "name": "Some", "category": "X"},
                  {"key": "otherChallenge", "name": "Other", "category": "X"}]
    sc = score(findings, challenges, app_truth={"someChallenge"})
    assert sc["solved"] == 1
    assert sc["app_confirmed"] == 1
    row = [c for c in sc["by_challenge"] if c["key"] == "someChallenge"][0]
    assert row["status"] == "app-confirmed"
