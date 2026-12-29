"""Payload mutation engine — when one form of a payload fails, try them all.

A 30-year pentester never fires a payload once. The same semantic payload has
dozens of wire forms — URL-encoded, double-encoded, base64, hex, HTML
entities, unicode escapes, overlong UTF-8, mixed case, null-byte injected —
and filters/WAFs/parsers each fold to a different one. This module generates
the mutation battery deterministically; the agent fires the set and watches
for the one that lands.

Pure functions, no network: the caller fires the requests and judges the
responses (evidence discipline stays with the attack modules).
"""

from __future__ import annotations

import base64
import urllib.parse


def url_encode(payload: str) -> str:
    return urllib.parse.quote(payload, safe="")


def double_url_encode(payload: str) -> str:
    return urllib.parse.quote(urllib.parse.quote(payload, safe=""), safe="")


def base64_encode(payload: str) -> str:
    return base64.b64encode(payload.encode()).decode()


def hex_encode(payload: str) -> str:
    """Every byte as \\xNN — classic filter evasion for command contexts."""
    return "".join(f"\\x{b:02x}" for b in payload.encode())


def html_entities(payload: str) -> str:
    """&#NN; decimal entities — folds XSS filters that match literal chars."""
    return "".join(f"&#{ord(c)};" for c in payload)


def unicode_escapes(payload: str) -> str:
    """\\u00NN per character — JS/JSON parser contexts."""
    return "".join(f"\\u{ord(c):04x}" for c in payload)


def overlong_utf8(payload: str) -> bytes:
    """Two-byte overlong UTF-8 for ASCII chars — bypasses naive ASCII filters
    while still decoding to the original character in lenient parsers."""
    out = bytearray()
    for ch in payload.encode():
        if ch < 0x80:
            out += bytes((0xC0 | (ch >> 6), 0x80 | (ch & 0x3F)))
        else:
            out.append(ch)
    return bytes(out)


def mixed_case(payload: str) -> str:
    """aLtErNaTiNg case — folds case-sensitive string-matching filters."""
    return "".join(c.upper() if i % 2 else c.lower() for i, c in enumerate(payload))


def null_byte_inject(payload: str) -> str:
    """%00 after each word boundary — truncates suffix checks in C backends."""
    return payload.replace(" ", "%00 ").replace("/", "%00/")


def utf8_encoded(payload: str) -> str:
    """UTF-8 bytes shown as %NN percent-encoding — multi-byte form."""
    return "".join(f"%{b:02X}" for b in payload.encode("utf-8"))


# The battery, in the order a human works through it: cheap transforms first,
# exotic encodings last. Each entry: (label, wire form as str-or-bytes).
def mutate(payload: str) -> list[tuple[str, str | bytes]]:
    """Every wire form of one payload. Labels are stable for evidence logs."""
    return [
        ("raw", payload),
        ("url", url_encode(payload)),
        ("double-url", double_url_encode(payload)),
        ("utf8-percent", utf8_encoded(payload)),
        ("base64", base64_encode(payload)),
        ("hex", hex_encode(payload)),
        ("html-entities", html_entities(payload)),
        ("unicode-escapes", unicode_escapes(payload)),
        ("mixed-case", mixed_case(payload)),
        ("null-byte", null_byte_inject(payload)),
        ("overlong-utf8", overlong_utf8(payload)),
    ]


def mutate_table(payload: str) -> list[dict]:
    """JSON-friendly form for the agent tool: [{label, form}, ...]."""
    out = []
    for label, form in mutate(payload):
        if isinstance(form, bytes):
            form = "".join(f"\\x{b:02x}" for b in form)
        out.append({"label": label, "form": form})
    return out
