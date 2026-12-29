"""Tests for account-recovery attacks: security-question resets, credential
lore, weak-crypto disclosure, hidden seasonal product, data-export injection,
IaC key extraction."""

from __future__ import annotations

import json

from zeroday.attack import AttackContext
from zeroday.attacks.account_recovery import (CredentialLore, DataExportInjection,
                                              HiddenSeasonalProduct,
                                              IacKeyExtraction,
                                              SecurityQuestionReset,
                                              WeakCryptoInformer)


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
        if params and params.get("email"):
            return self.routes.get(("GET", url + "?email=" + params["email"]))
        return self.routes.get(("GET", url))

    def post(self, url: str, json=None, headers=None, **kw):
        return self.routes.get(("POST", url))


def _ctx(client: FakeClient) -> AttackContext:
    return AttackContext(client=client, surface=[], endpoints=[],
                         info={}, target=client.base_url)


def test_security_question_reset_with_lore_answer():
    client = FakeClient("http://t.local")
    # question fetch is keyed by email param
    for persona in ("jim", "bender", "morty", "uvogin", "amy", "bjoern"):
        for dom in ("juice-sh.op", "owasp.org"):
            email = f"{persona}@{dom}"
            qtext = {"jim": "Your eldest siblings middle name?"}.get(persona)
            if qtext:
                client.add("GET", f"http://t.local/rest/user/security-question?email={email}",
                           FakeResp("", {"question": {"question": qtext}}, 200))
            client.add("POST", "http://t.local/rest/user/reset-password",
                       FakeResp("", {"user": {"email": email}}, 200))
    findings = SecurityQuestionReset.run(_ctx(client))
    assert any("jim@juice-sh.op" in f.title and f.severity == "critical"
               for f in findings)


def test_credential_lore_identity_proven():
    client = FakeClient("http://t.local")
    client.add("POST", "http://t.local/rest/user/login", FakeResp(
        "", {"authentication": {"token": "t0k", "umail": "amy@juice-sh.op"}}, 200))
    findings = CredentialLore.run(_ctx(client))
    assert any("amy@juice-sh.op" in f.title for f in findings)


def test_credential_lore_silent_without_token():
    client = FakeClient("http://t.local")
    assert CredentialLore.run(_ctx(client)) == []


def test_weak_crypto_informer_files_disclosure():
    client = FakeClient("http://t.local")
    client.add("GET", "http://t.local/rest/captcha",
               FakeResp("", {"captchaId": 1, "captcha": "2+2"}, 200))
    client.add("POST", "http://t.local/api/Feedbacks", FakeResp("", {"ok": 1}, 201))
    findings = WeakCryptoInformer.run(_ctx(client))
    assert any("MD5" in f.title for f in findings)


def test_hidden_seasonal_product_via_sqli():
    client = FakeClient("http://t.local")
    client.add("GET", "http://t.local/rest/products/search", FakeResp(
        "", {"data": [{"id": 10, "name": "Christmas Surprise"}]}, 200))
    client.add("POST", "http://t.local/rest/user/login", FakeResp(
        "", {"authentication": {"token": "t0k", "bid": 7}}, 200))
    client.add("POST", "http://t.local/api/BasketItems", FakeResp("", {"ok": 1}, 201))
    findings = HiddenSeasonalProduct.run(_ctx(client))
    assert any("Christmas Surprise" in f.title for f in findings)


def test_data_export_injection():
    client = FakeClient("http://t.local")
    client._auth_headers = {"Authorization": "Bearer x"}
    client.add("POST", "http://t.local/rest/user/data-export", FakeResp(
        "", {"users": [{"email": "admin@juice-sh.op", "password": "hash"}]}, 200))
    findings = DataExportInjection.run(_ctx(client))
    assert any("Data-export server-side injection" in f.title for f in findings)


def test_iac_key_extraction_from_transcript():
    client = FakeClient("http://t.local")
    client.transcript = [Rec("http://t.local/infrastructure/terraform/main.tf",
                             'resource "x" { secret_key = "AKIAIOSFODNN7EXAMPLE" }')]
    findings = IacKeyExtraction.run(_ctx(client))
    assert any("Access keys leaked" in f.title for f in findings)


def test_iac_key_extraction_silent_on_clean_files():
    client = FakeClient("http://t.local")
    client.transcript = [Rec("http://t.local/infrastructure/terraform/main.tf",
                             'resource "null_resource" "x" {}')]
    assert IacKeyExtraction.run(_ctx(client)) == []
