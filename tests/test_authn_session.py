"""Tests for operator login + session-cookie attack surface + WAF bypass.

No network: FakeClient/FakeFakeResp pattern from test_broken_auth.py.
"""

from __future__ import annotations

import base64
import json

from zeroday.attack import AttackContext
from zeroday.attacks.session_security import SessionSecurity
from zeroday.attacks.waf_bypass import WAFBypass, detect_challenge
from zeroday.authn import (decode_cookie_value, detect_serialized, login_as_user,
                           shannon_entropy)
from zeroday.recon import fingerprint_cookies, os_hint


class FakeCookie:
    def __init__(self, name: str, value: str) -> None:
        self.name = name
        self.value = value


class FakeResp:
    def __init__(self, url: str, body="", status: int = 200,
                 headers: dict | None = None, cookies: list | None = None) -> None:
        self.url = url
        self.status_code = status
        self.headers = headers or {"Content-Type": "application/json"}
        self.text = body if isinstance(body, str) else json.dumps(body)
        self.cookies = cookies or []

    def json(self):
        return json.loads(self.text)


class FakeClient:
    def __init__(self, base: str) -> None:
        self.base_url = base
        self.routes = {}

    def add(self, method: str, url: str, resp: FakeResp) -> None:
        self.routes[(method, url)] = resp

    def get(self, url: str, headers: dict | None = None, **kw):
        # Header-keyed routes win (tamper/bypass proofs).
        if headers and ("GET", url, tuple(sorted(headers.items()))) in self.routes:
            return self.routes[("GET", url, tuple(sorted(headers.items())))]
        return self.routes.get(("GET", url))

    def post(self, url: str, json=None, data=None, headers: dict | None = None, **kw):
        return self.routes.get(("POST", url))


class FakeSession:
    def __init__(self) -> None:
        self.jwt = None
        self.email = None
        self.username = None
        self.password = None
        self.login_url = None
        self.authenticated = False


def _ctx(client: FakeClient, endpoints=None, session=None) -> AttackContext:
    return AttackContext(client=client, surface=[], endpoints=endpoints or [],
                         info={}, target=client.base_url, session=session)


# --------------------------------------------------------------------- helpers

def test_shannon_entropy_distinguishes_strong_and_weak():
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaaaa") < 0.1
    assert shannon_entropy("a1b2c3d4e5f6g7h8") > 3.0


def test_detect_serialized_classifies_blobs():
    assert detect_serialized(base64.b64encode(b"\xac\xed\x00\x05sr").decode()) == "java"
    assert detect_serialized(base64.b64encode(b"\x80\x04\x95\x10").decode()) == "pickle"
    assert detect_serialized(base64.b64encode(b'O:8:"stdClass":1:{s:1:"a";i:1;}').decode()) == "php"
    assert detect_serialized("just-a-random-token-value-1234567890abcdef") is None


def test_decode_cookie_value_handles_url_encoding_and_plain():
    assert decode_cookie_value("hello%20world") == b"hello world"
    assert decode_cookie_value("not-base64!!!") == b"not-base64!!!"


# -------------------------------------------------------------------- login_as

def test_login_as_user_succeeds_with_json_shape():
    client = FakeClient("http://t.local")
    client.add("POST", "http://t.local/rest/user/login",
               FakeResp("http://t.local/rest/user/login",
                        {"authentication": {"token": "a.b.c"}}, 200))
    sess = FakeSession()
    assert login_as_user(client, sess, "operator@client.com", "s3cret") is True
    assert sess.authenticated is True
    assert sess.jwt == "a.b.c"
    assert sess.username == "operator@client.com"


def test_login_as_user_fails_closed_when_rejected():
    client = FakeClient("http://t.local")
    sess = FakeSession()
    assert login_as_user(client, sess, "bad", "creds") is False
    assert sess.authenticated is False


# -------------------------------------------------------------- session module

def test_weak_session_token_is_flagged():
    client = FakeClient("http://t.local")
    client.add("GET", "http://t.local/", FakeResp(
        "http://t.local/", "ok", 200, cookies=[FakeCookie("sessionid", "1234")]))
    findings = SessionSecurity.run(_ctx(client))
    assert any("Weak session token" in f.title and f.confidence == "confirmed"
               for f in findings)


def test_strong_session_token_is_not_flagged():
    strong = "kX9$mQ2#vL8&nP4!sR7@wE3*tY6^uI1("
    client = FakeClient("http://t.local")
    client.add("GET", "http://t.local/", FakeResp(
        "http://t.local/", "ok", 200, cookies=[FakeCookie("sessionid", strong)]))
    findings = SessionSecurity.run(_ctx(client))
    assert not any("Weak session token" in f.title for f in findings)


def test_serialized_cookie_confirmed_by_error_oracle():
    java_blob = base64.b64encode(b"\xac\xed\x00\x05sr\x00").decode()
    client = FakeClient("http://t.local")
    client.add("GET", "http://t.local/", FakeResp(
        "http://t.local/", "ok", 200, cookies=[FakeCookie("session", java_blob)]))
    client.add("POST", "http://t.local/", FakeResp(
        "http://t.local/", "java.io.InvalidClassException: filter status", 500))
    findings = SessionSecurity.run(_ctx(client))
    assert any("deserialization via session cookie" in f.title
               and f.confidence == "confirmed" for f in findings)


def test_cookie_tamper_privesc_confirmed_on_status_flip():
    claims = base64.b64encode(json.dumps({"user": "bob", "admin": False}).encode()).decode()
    forged = base64.b64encode(json.dumps({"user": "bob", "admin": True}).encode()).decode()
    client = FakeClient("http://t.local")
    client.add("GET", "http://t.local/", FakeResp(
        "http://t.local/", "ok", 200, cookies=[FakeCookie("session", claims)]))
    base_route = ("GET", "http://t.local/admin")
    client.routes[base_route + (tuple(sorted({"Cookie": f"session={claims}"}.items())),)] = \
        FakeResp("http://t.local/admin", "denied", 403)
    client.routes[base_route + (tuple(sorted({"Cookie": f"session={forged}"}.items())),)] = \
        FakeResp("http://t.local/admin", "welcome admin", 200)
    findings = SessionSecurity.run(_ctx(client, endpoints=["/admin"]))
    assert any("Privilege escalation via session-cookie tampering" in f.title
               and f.severity == "critical" and f.confidence == "confirmed"
               for f in findings)


def test_session_fixation_confirmed_when_token_not_rotated():
    client = FakeClient("http://t.local")
    fixed = "kX9mQ2vL8nP4sR7wE3tY6uI1oP5aS8dF"
    client.add("GET", "http://t.local/", FakeResp(
        "http://t.local/", "ok", 200, cookies=[FakeCookie("sessionid", fixed)]))
    client.add("POST", "http://t.local/rest/user/login", FakeResp(
        "http://t.local/rest/user/login", {"success": True}, 200,
        cookies=[FakeCookie("sessionid", fixed)]))
    sess = FakeSession()
    sess.authenticated = True
    sess.email = "op@client.com"
    sess.password = "pw"
    sess.login_url = "http://t.local/rest/user/login"
    findings = SessionSecurity.run(_ctx(client, session=sess))
    assert any("Session fixation" in f.title and f.confidence == "confirmed"
               for f in findings)


# ------------------------------------------------------------------ waf bypass

def test_challenge_detection_labels_vendors():
    assert detect_challenge('<script src="https://challenges.cloudflare.com/x.js">', []) \
        == "Cloudflare JS challenge"
    assert detect_challenge("ok", ["_abck"]) == "Akamai Bot Manager"
    assert detect_challenge("plain page", ["sessionid"]) is None


def test_waf_bypass_confirmed_only_on_real_flip():
    client = FakeClient("http://t.local")
    block = FakeResp("http://t.local/", "Attention Required! | Cloudflare", 403)
    client.add("GET", "http://t.local/", block)
    bypass_headers = {"X-Forwarded-For": "127.0.0.1"}
    client.routes[("GET", "http://t.local/",
                   tuple(sorted(bypass_headers.items())))] = \
        FakeResp("http://t.local/", "real app content", 200)
    findings = WAFBypass.run(_ctx(client))
    assert any("WAF bypass via header spoofing" in f.title
               and f.confidence == "confirmed" for f in findings)
    assert any("Active anti-bot challenge" in f.title for f in findings)


def test_waf_bypass_silent_when_not_blocked():
    client = FakeClient("http://t.local")
    client.add("GET", "http://t.local/", FakeResp("http://t.local/", "hello", 200))
    assert WAFBypass.run(_ctx(client)) == []


# --------------------------------------------------------------- fingerprint

def test_fingerprint_cookies_maps_conventions():
    tech = fingerprint_cookies(["JSESSIONID", "connect.sid", "track"])
    assert "Java (Servlet/Tomcat/Jetty)" in tech
    assert "Node.js (Express)" in tech


def test_os_hint_calls_windows_and_linux():
    assert os_hint({"Server": "Microsoft-IIS/10.0"}, []) == "Windows"
    assert os_hint({"Server": "Apache/2.4.52 (Ubuntu)"}, []) == "Linux (Ubuntu)"
    assert os_hint({}, ["ASP.NET (IIS/Windows)"]) == "Windows"
    assert os_hint({"Server": "nginx"}, []) is None
