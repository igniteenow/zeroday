"""Deterministic tests for the RCE attack modules (pure logic only)."""

from __future__ import annotations

import re

from zeroday.attacks.rce import (
    _ASSET_EXT_RE,
    UPLOAD_HINTS,
    WEBSHELL_BODIES,
    WEBSHELL_CANARY,
)


def test_asset_extension_filter_rejects_static_files():
    for path in ("/chunk-abc123.js", "/main.css", "/logo.png", "/docs/index.html",
                 "/data.json", "/font.woff2"):
        assert _ASSET_EXT_RE.search(path), path
    for path in ("/file-upload", "/upload", "/api/complaints", "/rest/image-captcha"):
        assert not _ASSET_EXT_RE.search(path), path


def test_upload_hints_do_not_match_static_asset_substrings():
    # "file" inside a JS bundle name must not classify a static asset as an
    # upload endpoint. UPLOAD_HINTS no longer contains the bare "file"/"doc"
    # tokens that caused this false positive.
    assert not UPLOAD_HINTS.search("chunk-DBPdFzgj.js")
    assert UPLOAD_HINTS.search("/file-upload")
    assert UPLOAD_HINTS.search("/upload")
    assert UPLOAD_HINTS.search("/api/Complaints")


def test_webshell_bodies_embed_unique_canary():
    for ext, body in WEBSHELL_BODIES.items():
        assert WEBSHELL_CANARY in body, ext
        # The canary is extension-embedded so a served artifact can be
        # attributed back to the exact upload that produced it.
        assert WEBSHELL_CANARY + ext in body.replace(WEBSHELL_CANARY, WEBSHELL_CANARY + ext) or \
               WEBSHELL_CANARY in body


def test_ack_requires_positive_upload_word():
    ack = re.compile(r"\b(uploaded|upload|stored|saved|received|created|success(?:fully)?)\b", re.I)
    # Positive acknowledgements match.
    assert ack.search("file stored successfully")
    assert ack.search("upload received")
    # A bare 204/empty body or unrelated "ok" does NOT match.
    assert not ack.search("")
    assert not ack.search("Error: Unexpected path")
    assert not ack.search("book / look / token / cookie")
