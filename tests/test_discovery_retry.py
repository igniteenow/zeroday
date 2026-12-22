"""Deterministic tests for OpenAPI discovery and stateful auth-retry."""

from __future__ import annotations

from unittest import mock

from zeroday.enumeration import (
    _collect_servers,
    _extract_embedded_json,
    _parse_openapi,
    _resolve_ref,
    _surface_from_openapi,
)
from zeroday.http_client import HttpClient


# ---------------------------------------------------------------------------
# OpenAPI parsing
# ---------------------------------------------------------------------------

def test_extract_embedded_json_from_swagger_ui_init():
    js = 'var options = { "swaggerDoc": { "openapi": "3.0.0", "paths": {"/orders": {}} }, "deep": 1 };'
    extracted = _extract_embedded_json(js)
    assert extracted is not None
    assert '"openapi"' in extracted and '"paths"' in extracted


def test_parse_openapi_from_yaml_and_json_and_embedded():
    # JSON
    assert _parse_openapi('{"openapi":"3.0.0","paths":{}}')["openapi"] == "3.0.0"
    # YAML
    doc = _parse_openapi("openapi: 3.0.0\npaths:\n  /a:\n    get: {}\n")
    assert doc is not None and "/a" in doc["paths"]
    # Embedded swagger-ui-init.js
    js = 'window.onload=function(){var options={"swaggerDoc":{"openapi":"3.0.0","paths":{"/x":{}}}}};'
    assert _parse_openapi(js) is not None


def test_collect_servers_resolves_relative_base():
    spec = {"servers": [{"url": "/b2b/v2"}]}
    servers = _collect_servers(spec, "http://h:3000")
    assert servers == ["http://h:3000/b2b/v2"]


def test_resolve_ref_and_body_field_names():
    spec = {
        "servers": [{"url": "/b2b/v2"}],
        "paths": {
            "/orders": {"post": {"requestBody": {
                "content": {"application/json": {
                    "schema": {"$ref": "#/components/schemas/Order"}}}}}}},
        "components": {"schemas": {"Order": {
            "properties": {"cid": {}, "orderLinesData": {}}}}},
    }
    surface = _surface_from_openapi(spec, "http://h:3000")
    assert len(surface) == 1
    sink = surface[0]
    assert sink["method"] == "POST"
    assert sink["path"] == "/b2b/v2/orders"
    assert "orderLinesData" in sink["params"]
    assert "cid" in sink["params"]


# ---------------------------------------------------------------------------
# Stateful auth-retry
# ---------------------------------------------------------------------------

class _FakeResp:
    def __init__(self, status):
        self.status_code = status
        self.headers = {}
        self.text = ""

    @property
    def ok(self):
        return self.status_code < 400


def test_auth_retry_on_401_is_opt_in():
    client = HttpClient("http://h:3000", rate_limit=0.0)
    client.set_auth_headers({"Authorization": "Bearer jwt"})
    calls = []

    def fake_request(method, url, **kw):
        hdr = kw.get("headers") or {}
        calls.append(hdr.get("Authorization"))
        if "Authorization" not in hdr:
            return _FakeResp(401)
        return _FakeResp(200)

    with mock.patch.object(client.session, "request", side_effect=fake_request):
        resp = client.authed_get("http://h:3000/api/Users")
    assert resp.status_code == 200
    # First call unauthenticated -> 401, second call with Bearer -> 200.
    assert calls == [None, "Bearer jwt"]
    # Both attempts recorded in the transcript.
    assert [r.status for r in client.transcript] == [401, 200]


def test_default_get_does_not_auto_retry():
    # Regression guard: a plain get() must NOT silently retry with auth — this
    # is what corrupted the JWT/IDOR unauthenticated baselines.
    client = HttpClient("http://h:3000", rate_limit=0.0)
    client.set_auth_headers({"Authorization": "Bearer jwt"})
    calls = []

    def fake_request(method, url, **kw):
        hdr = kw.get("headers") or {}
        calls.append(hdr.get("Authorization"))
        return _FakeResp(401)

    with mock.patch.object(client.session, "request", side_effect=fake_request):
        resp = client.get("http://h:3000/api/Users")
    assert resp.status_code == 401
    assert calls == [None]  # only one attempt; no retry


def test_no_retry_when_already_authed():
    client = HttpClient("http://h:3000", rate_limit=0.0)
    client.set_auth_headers({"Authorization": "Bearer jwt"})
    calls = []

    def fake_request(method, url, **kw):
        hdr = kw.get("headers") or {}
        calls.append(hdr.get("Authorization"))
        return _FakeResp(200)

    with mock.patch.object(client.session, "request", side_effect=fake_request):
        resp = client.authed_get("http://h:3000/api/Users",
                                 headers={"Authorization": "Bearer jwt"})
    assert resp.status_code == 200
    # Already authenticated -> no second attempt.
    assert calls == ["Bearer jwt"]
