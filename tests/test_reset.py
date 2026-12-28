"""Tests for the password-reset takeover module."""

from __future__ import annotations

from zeroday.attack import get_module, module_names
from zeroday.taxonomy import TAXONOMY


def test_password_reset_registered():
    assert type(get_module("password_reset")).__name__ == "PasswordResetFlow"


def test_password_reset_in_module_names():
    assert "password_reset" in module_names()


def test_password_reset_in_taxonomy():
    assert "password_reset" in TAXONOMY["auth"][1]


def test_reset_module_returns_nothing_without_reset_surface():
    """A target with no reset endpoint and no seeded leak yields no findings."""
    class _Resp:
        status_code = 404
        text = ""
        headers = {}
    class _Client:
        base_url = "http://127.0.0.1:1"
        def get(self, url, **kw): return _Resp()
        def post(self, url, **kw): return _Resp()
    class _Ctx:
        client = _Client()
        surface = []
        endpoints = []
        info = {}
        session = None
        raw = None
        llm = None
        target = "http://127.0.0.1:1"
        config = {}
        browser = None
    out = get_module("password_reset").run(_Ctx())
    assert out == []


def test_benchmark_signatures_for_reset():
    from zeroday.benchmark import CHALLENGE_SIGNATURES
    assert "resetAnyAnswerChallenge" in CHALLENGE_SIGNATURES
    assert "resetCommonAnswerChallenge" in CHALLENGE_SIGNATURES
