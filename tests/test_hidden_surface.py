"""Tests for hidden-surface hunting: SPA routes, forbidden files, decode-and-follow,
log credential harvest, CAPTCHA solving, registration abuse."""

from __future__ import annotations

import base64
import json

from zeroday.attack import AttackContext
from zeroday.attacks.hidden import (CaptchaBypass, DecodeAndFollow,
                                    ForbiddenFileRetrieval, HiddenRoutes,
                                    LogCredentialHarvest,
                                    RegistrationAbuseExtra, _safe_eval)


class FakeResp:
    def __init__(self, url: str, body="", status: int = 200, headers=None) -> None:
        self.url = url
        self.status_code = status
        self.headers = headers or {"Content-Type": "text/html"}
        self.text = body if isinstance(body, str) else json.dumps(body)
        self.cookies = []

    def json(self):
        return json.loads(self.text)


class Rec:
    def __init__(self, url: str, body: str, status: int = 200) -> None:
        self.url = url
        self.response_body = body
        self.status = status
        self.method = "GET"
        self.response_headers = {}


class FakeClient:
    def __init__(self, base: str) -> None:
        self.base_url = base
        self.routes = {}
        self.transcript = []

    def add(self, method: str, url: str, resp: FakeResp) -> None:
        self.routes[(method, url)] = resp

    def get(self, url: str, **kw):
        return self.routes.get(("GET", url))

    def post(self, url: str, json=None, data=None, **kw):
        return self.routes.get(("POST", url))


def _ctx(client: FakeClient, endpoints=None) -> AttackContext:
    return AttackContext(client=client, surface=[], endpoints=endpoints or [],
                         info={}, target=client.base_url)


def test_hidden_routes_flags_unlinked_routes():
    client = FakeClient("http://t.local")
    client.add("GET", "http://t.local/",
               FakeResp("", '<script src="/main.js"></script>', 200))
    client.add("GET", "http://t.local/main.js", FakeResp(
        "", '{path:"home"},`routerLink`,`/score-board`,()=>[`privacy-security/privacy-policy`]', 200,
        headers={"Content-Type": "application/javascript"}))
    findings = HiddenRoutes.run(_ctx(client))
    routes = [f.endpoint for f in findings]
    assert any("score-board" in r for r in routes)
    assert any("privacy-security/privacy-policy" in r for r in routes)
    assert not any("home" in r for r in routes)  # not interesting — quiet


def test_forbidden_file_retrieval_via_poison_suffix():
    client = FakeClient("http://t.local")
    client.add("GET", "http://t.local/ftp/",
               FakeResp("", '<a href="eastere.gg">eastere.gg</a>', 200))
    client.add("GET", "http://t.local/ftp/eastere.gg", FakeResp("", "forbidden", 403))
    client.add("GET", "http://t.local/ftp/eastere.gg%2500.md",
               FakeResp("", "SECRET EGG CONTENT", 200))
    findings = ForbiddenFileRetrieval.run(_ctx(client))
    assert any("Forbidden file retrieved" in f.title and "eastere.gg" in f.title
               and f.confidence == "confirmed" for f in findings)


def test_forbidden_file_silent_when_nothing_blocked():
    client = FakeClient("http://t.local")
    client.add("GET", "http://t.local/ftp/", FakeResp("", "", 403))
    assert ForbiddenFileRetrieval.run(_ctx(client)) == []


def test_decode_and_follow_resolves_nested_pointer():
    blob = base64.b64encode(b"the secret lives at /the/devs/lair").decode()
    client = FakeClient("http://t.local")
    client.transcript = [Rec("http://t.local/ftp/eastere.gg%2500.md",
                             f"congrats, next: {blob}")]
    client.add("GET", "http://t.local/the/devs/lair",
               FakeResp("", "you found it", 200))
    findings = DecodeAndFollow.run(_ctx(client))
    assert any("Encoded pointer" in f.title and "/the/devs/lair" in f.title
               for f in findings)


def test_log_credential_harvest_proves_login():
    basic = base64.b64encode(b"admin@juice-sh.op:admin123").decode()
    client = FakeClient("http://t.local")
    client.add("GET", "http://t.local/support/logs",
               FakeResp("", f'GET / HTTP/1.1 Authorization: Basic {basic}', 200))
    client.add("POST", "http://t.local/rest/user/login", FakeResp(
        "", {"authentication": {"token": "eyJx.y.z", "umail": "admin@juice-sh.op"}}, 200))
    findings = LogCredentialHarvest.run(_ctx(client))
    assert any("Live credentials recovered" in f.title and f.severity == "critical"
               for f in findings)


def test_safe_eval_arithmetic_only():
    assert _safe_eval("5+3*2") == 11
    assert _safe_eval("10-4/2") == 8
    assert _safe_eval("__import__('os')") is None
    assert _safe_eval("open('x')") is None


def test_captcha_bypass_solves_and_proves():
    client = FakeClient("http://t.local")
    client.add("GET", "http://t.local/rest/captcha",
               FakeResp("", {"captchaId": 7, "captcha": "5+3*2"}, 200))
    client.add("POST", "http://t.local/api/Feedbacks", FakeResp("", {"success": True}, 201))
    findings = CaptchaBypass.run(_ctx(client))
    assert any("machine-solvable" in f.title and f.confidence == "confirmed"
               for f in findings)


def test_registration_abuse_empty_and_role_injection():
    client = FakeClient("http://t.local")
    client.add("POST", "http://t.local/api/Users",
               FakeResp("", {"data": {"email": "", "role": "admin"}}, 201,
                        headers={"Content-Type": "application/json"}))
    findings = RegistrationAbuseExtra.run(_ctx(client))
    assert any("Empty-credential" in f.title for f in findings)
    assert any("Admin role granted" in f.title and f.severity == "critical"
               for f in findings)
