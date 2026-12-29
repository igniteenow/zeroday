"""Tests for action capabilities: feedback rigging, policy surface, missing
encoding, API-only XSS, zip slip."""

from __future__ import annotations

import io
import json
import zipfile

from zeroday.attack import AttackContext
from zeroday.attacks.actions import (ApiOnlyXSS, FeedbackRigging,
                                     MissingEncoding, PolicySurface, ZipSlip)


class FakeResp:
    def __init__(self, url: str, body="", status: int = 200, headers=None) -> None:
        self.url = url
        self.status_code = status
        self.headers = headers or {"Content-Type": "application/json"}
        self.text = body if isinstance(body, str) else json.dumps(body)
        self.cookies = []

    def json(self):
        return json.loads(self.text)


class FakeClient:
    def __init__(self, base: str) -> None:
        self.base_url = base
        self.routes = {}
        self.transcript = []

    def add(self, method: str, url: str, resp: FakeResp) -> None:
        self.routes[(method, url)] = resp

    def get(self, url: str, **kw):
        return self.routes.get(("GET", url))

    def post(self, url: str, **kw):
        return self.routes.get(("POST", url))

    def request(self, method: str, url: str, **kw):
        return self.routes.get((method, url))


def _ctx(client: FakeClient, endpoints=None) -> AttackContext:
    return AttackContext(client=client, surface=[], endpoints=endpoints or [],
                         info={}, target=client.base_url)


def test_zero_stars_accepted():
    client = FakeClient("http://t.local")
    client.add("GET", "http://t.local/rest/captcha",
               FakeResp("", {"captchaId": 1, "captcha": "2+2"}, 200))
    client.add("POST", "http://t.local/api/Feedbacks", FakeResp("", {"success": True}, 201))
    findings = FeedbackRigging.run(_ctx(client))
    assert any("Zero-star feedback" in f.title for f in findings)


def test_multiple_likes_proven_by_count():
    client = FakeClient("http://t.local")
    client.add("GET", "http://t.local/rest/captcha", FakeResp("", "nope", 404))
    reviews = {"data": [{"_id": "r1", "likesCount": 5}]}
    client.add("GET", "http://t.local/rest/products/1/reviews", FakeResp("", reviews, 200))
    client.add("POST", "http://t.local/rest/products/reviews", FakeResp("", {"ok": 1}, 201))
    findings = FeedbackRigging.run(_ctx(client))
    assert any("liked 5x by a single identity" in f.title for f in findings)


def test_policy_surface_finds_security_txt_and_language():
    client = FakeClient("http://t.local")
    client.add("GET", "http://t.local/.well-known/security.txt",
               FakeResp("", "Contact: mailto:sec@x", 200, {"Content-Type": "text/plain"}))
    client.add("GET", "http://t.local/assets/i18n/en.json", FakeResp("", {"a": "b"}, 200))
    client.add("GET", "http://t.local/assets/i18n/tlh_AA.json", FakeResp("", {"x": "y"}, 200))
    findings = PolicySurface.run(_ctx(client))
    titles = [f.title for f in findings]
    assert any("security.txt" in t for t in titles)
    assert any("tlh_AA" in t for t in titles)


def test_missing_encoding_detected():
    client = FakeClient("http://t.local")
    raw = "/assets/public/images/uploads/\U0001f63c.png"
    client.add("GET", "http://t.local" + raw, FakeResp("", "nf", 404))
    client.add("GET", "http://t.local/assets/public/images/uploads/%F0%9F%98%BC.png",
               FakeResp("", "PNG", 200))
    findings = MissingEncoding.run(_ctx(client))
    assert any("percent-encoded" in f.title for f in findings)


def test_api_only_xss_stored_and_read_back():
    client = FakeClient("http://t.local")
    payload = "<iframe src=\"javascript:alert(`xss`)\">"
    client.add("PUT", "http://t.local/api/Products/1", FakeResp("", {"ok": 1}, 200))
    client.add("GET", "http://t.local/api/Products/1",
               FakeResp("", "description: " + payload, 200))
    findings = ApiOnlyXSS.run(_ctx(client))
    assert any("API-only persisted XSS" in f.title for f in findings)


def test_zip_slip_proven_by_readback():
    client = FakeClient("http://t.local")
    client.add("POST", "http://t.local/file-upload", FakeResp("", {"ok": 1}, 204))
    client.add("GET", "http://t.local/ftp/zeroday-zipslip-marker.txt",
               FakeResp("", "zeroday archive-traversal proof", 200,
                        {"Content-Type": "text/plain"}))
    findings = ZipSlip.run(_ctx(client))
    assert any("zip slip" in f.title and f.severity == "critical" for f in findings)


def test_zip_slip_silent_when_no_writeback():
    client = FakeClient("http://t.local")
    client.add("POST", "http://t.local/file-upload", FakeResp("", {"ok": 1}, 204))
    assert ZipSlip.run(_ctx(client)) == []
