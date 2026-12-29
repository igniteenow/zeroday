"""Tests for the deep per-class attack modules (attacks/depth.py).

Pure-logic tests: module registration, taxonomy coverage, helper behavior,
and never-raise behavior against dead/stub clients. No live network.
"""

from __future__ import annotations

from zeroday.attack import get_module, module_names
from zeroday.attacks.depth import (
    _EMAIL_RE,
    _PLACEHOLDER_RE,
    _SECRET_PATTERNS,
    _raw_reflected,
    _xxe_doc,
)
from zeroday.taxonomy import TAXONOMY

NEW_MODULES = [
    "xxe_upload", "nosql_body", "login_harvest", "header_xss", "api_xss",
    "upload_abuse", "redirect_allowlist", "js_secret_scan", "obscure_files",
    "feedback_forgery", "ssti_auth", "reflected_xss_html",
]


class _DeadResp:
    """A response stub that yields nothing exploitable."""
    status_code = 404
    text = ""
    headers = {"Content-Type": "text/html"}

    def json(self):
        raise ValueError("no json")


class _DeadClient:
    base_url = "http://127.0.0.1:1"
    timeout = 0.1

    def get(self, *a, **k):
        return _DeadResp()

    post = put = patch = delete = head = options = get


class _Ctx:
    client = _DeadClient()
    surface = []
    endpoints = []
    info = {}
    session = None


def test_modules_registered():
    names = module_names()
    for name in NEW_MODULES:
        assert name in names, f"{name} not registered"
        assert get_module(name) is not None


def test_taxonomy_covers_new_modules():
    mapped = {m for _label, mods in TAXONOMY.values() for m in mods}
    for name in NEW_MODULES:
        assert name in mapped, f"{name} missing from taxonomy"


def test_modules_never_raise_on_dead_target():
    ctx = _Ctx()
    for name in NEW_MODULES:
        mod = get_module(name)
        out = mod.run(ctx)
        assert out == [], f"{name} should find nothing on a dead target"


def test_xxe_doc_shape():
    doc = _xxe_doc("file:///etc/passwd")
    assert "DOCTYPE" in doc and "ENTITY xxe" in doc
    assert "file:///etc/passwd" in doc


def test_raw_reflected_exact_match_only():
    assert _raw_reflected("<div><script>x</script></div>", "<script>x</script>")
    assert not _raw_reflected("&lt;script&gt;x&lt;/script&gt;", "<script>x</script>")


def test_email_harvest_regex():
    body = '{"status":"success","data":[{"author":"jim@juice-sh.op"},{"author":"bender@juice-sh.op"}]}'
    assert _EMAIL_RE.findall(body) == ["jim@juice-sh.op", "bender@juice-sh.op"]
    assert not _EMAIL_RE.findall('{"author":"not-an-email"}')


def test_placeholder_filter_kills_demo_keys():
    assert _PLACEHOLDER_RE.search("your-api-key-here")
    assert _PLACEHOLDER_RE.search("example_key_12345678901234")
    assert not _PLACEHOLDER_RE.search("AIzaSyD4iE0realkeyvaluehere123")


def test_secret_patterns_match_live_shapes_only():
    g = dict(_SECRET_PATTERNS)
    google = next(rx for rx, label in _SECRET_PATTERNS if label == "Google API key")
    assert google.search("var k='AIzaSyD4iE0abcdefghijklmnopqrstuvw12345';")
    aws = next(rx for rx, label in _SECRET_PATTERNS if label == "AWS access key id")
    assert aws.search("AKIAIOSFODNN7EXAMPLE")
    generic = next(rx for rx, label in _SECRET_PATTERNS if label == "hardcoded API key")
    assert generic.search('"apiKey": "abcdef0123456789abcdef01"')
    assert not generic.search('"apiKey": "short"')
    del g
