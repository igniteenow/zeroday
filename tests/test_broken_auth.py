"""Broken-authentication module tests.

RED first: weak-password acceptance is proven only by registering/logging in a
throwaway account with a weak password; security-question leaks require a real
question object; user enumeration requires a real response oracle.
"""

from __future__ import annotations

import json

from zeroday.attack import AttackContext
from zeroday.attacks.broken_auth import (
    BrokenAuthentication,
    analyze_security_question,
    login_oracle_differs,
    weak_password_proven,
)


class FakeResp:
    def __init__(self, url: str, body, status: int = 200, headers: dict | None = None) -> None:
        self.url = url
        self.status_code = status
        self.headers = headers or {"Content-Type": "application/json"}
        self.text = body if isinstance(body, str) else json.dumps(body)

    def json(self):
        return json.loads(self.text)


class FakeClient:
    def __init__(self, base: str) -> None:
        self.base_url = base
        self.rate_limit = 0.0
        self.timeout = 1.0
        self.verify_tls = False
        self.transcript = []
        self.routes = {}

    def add(self, method: str, url: str, resp: FakeResp) -> None:
        self.routes[(method, url)] = resp

    def get(self, url: str, **kw):
        return self.routes.get(("GET", url))

    def post(self, url: str, json=None, **kw):
        return self.routes.get(("POST", url))


def _ctx(client: FakeClient) -> AttackContext:
    return AttackContext(
        client=client,  # type: ignore[arg-type]
        surface=[
            {"method": "POST", "path": "/api/Users", "params": ["email", "password", "passwordRepeat"]},
            {"method": "POST", "path": "/rest/user/login", "params": ["email", "password"]},
        ],
        endpoints=["/rest/user/security-question", "/rest/user/reset-password", "/api/Users", "/rest/user/login"],
        info={},
        target=client.base_url,
    )


def test_weak_password_proven_requires_register_and_login_token():
    assert weak_password_proven(201, '{"authentication":{"token":"eyJabc.def.ghi"}}')
    assert not weak_password_proven(201, '{"status":"success"}')
    assert not weak_password_proven(400, '{"authentication":{"token":"eyJabc.def.ghi"}}')


def test_security_question_analysis_requires_real_foreign_question():
    hit = analyze_security_question(
        "admin@example.com", "me@robo-test.local",
        '{"question":{"id":2,"question":"What is your mother\'s maiden name?"}}')
    assert hit is not None
    assert hit["email"] == "admin@example.com"
    assert "maiden" in hit["question"]
    assert analyze_security_question(
        "admin@example.com", "me@robo-test.local", "{}") is None
    assert analyze_security_question(
        "me@robo-test.local", "me@robo-test.local",
        '{"question":{"id":2,"question":"What?"}}') is None


def test_login_oracle_requires_distinguishing_response():
    assert login_oracle_differs(401, "Invalid email or password.", 401, "Invalid email or password.") is False
    assert login_oracle_differs(401, "Wrong password.", 401, "No such user.") is True
    assert login_oracle_differs(200, "ok", 401, "no") is False


def test_registration_succeeded_requires_success_marker():
    from zeroday.attacks.broken_auth import registration_succeeded

    assert registration_succeeded(201, '{"data":{"id":42,"email":""}}')
    assert registration_succeeded(200, '{"authentication":{"token":"eyJabc.def.ghi"}}')
    assert not registration_succeeded(400, '{"error":"email required"}')
    assert not registration_succeeded(201, '{"status":"ok"}')


def test_module_finds_empty_registration_and_password_repeat(monkeypatch):
    base = "http://127.0.0.1:3000"
    client = FakeClient(base)
    client.add("POST", base + "/api/Users", FakeResp(base + "/api/Users", {"data": {"id": 42, "email": ""}}, 201))
    monkeypatch.setattr("zeroday.attacks.broken_auth.HttpClient", lambda *a, **k: client)
    monkeypatch.setattr("zeroday.attacks.broken_auth._candidate_emails", lambda ctx, client: [])

    module = BrokenAuthentication
    findings = module.run(_ctx(client))
    titles = "\n".join(f.title for f in findings)
    assert "Empty user registration accepted" in titles
    assert "Password repeat" in titles
    assert all(f.confidence == "confirmed" for f in findings)


def test_module_finds_weak_password_policy_and_security_question_leak(monkeypatch):
    base = "http://127.0.0.1:3000"
    client = FakeClient(base)
    weak_email = "robo.weak@robo-test.local"
    client.add("POST", base + "/api/Users", FakeResp(base + "/api/Users", {"data": {"email": weak_email}}, 201))
    client.add("POST", base + "/rest/user/login", FakeResp(
        base + "/rest/user/login", {"authentication": {"token": "eyJabc.def.ghi"}}, 200))
    client.add("GET", base + "/rest/user/security-question?email=admin%40example.com", FakeResp(
        base + "/rest/user/security-question?email=admin%40example.com",
        {"question": {"id": 2, "question": "What is your mother's maiden name?"}}, 200))
    monkeypatch.setattr("zeroday.attacks.broken_auth.HttpClient", lambda *a, **k: client)
    monkeypatch.setattr("zeroday.attacks.broken_auth._candidate_emails", lambda ctx, client: ["admin@example.com"])

    module = BrokenAuthentication  # @register returns the registered instance
    findings = module.run(_ctx(client))
    titles = "\n".join(f.title for f in findings)
    assert "Weak password policy" in titles
    assert "Security question exposed" in titles
    assert all(f.confidence == "confirmed" for f in findings)
