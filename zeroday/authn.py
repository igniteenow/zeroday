"""Operator-credential login and session-cookie analysis helpers.

Self-registration (``session.py``) gets the agent inside apps that let anyone
register. Real engagements come with credentials: ``--auth user:pass`` (or
``ZERODAY_AUTH_CREDS``) logs the agent in as the provided user so every
auth-gated module works with a real account.

Once inside, the session cookie itself is attack surface. The helpers here
measure it the way a human pentester does (token entropy, serialized-object
detection, role-claim extraction); the ``SessionSecurity`` attack module in
``attacks/session_security.py`` turns them into evidence-backed findings:

* **Brute-force resistance** — Shannon entropy + length of the session token;
  a short or low-entropy token is a hijackable session (A07).
* **Session fixation** — the token captured before login must rotate after
  login; an unchanged token means an attacker can plant a session (A07).
* **Deserialization via cookie** — serialized-object markers in the cookie
  value (Java ``rO0AB``, PHP ``O:..:"``, pickle opcodes); a tampered blob that
  triggers a deserialization error upgrades suspected -> confirmed (A08).
* **Privilege escalation via cookie tampering** — JSON role claims in the
  cookie are flipped (role->admin, admin false->true) and replayed; an
  auth-gated endpoint answering 200 where the untampered cookie drew 401/403
  is confirmed (A01/A07).
"""

from __future__ import annotations

import base64
import binascii
import json
import math
import re
from urllib.parse import unquote

from .session import _extract_token

# Cookie names that typically carry the session / auth state.
AUTH_COOKIE_RE = re.compile(r"sess|token|auth|sid|jwt|remember", re.I)

# Login endpoint path hints, tried when discovery found none.
LOGIN_PATH_HINTS = (
    "/rest/user/login", "/api/login", "/api/auth", "/api/auth/login",
    "/api/token", "/login", "/signin", "/auth/login",
)

# Field shapes for credential submission: JSON first, then form-encoded.
JSON_SHAPES = (
    ("email", "password"),
    ("username", "password"),
    ("user", "password"),
    ("login", "password"),
    ("username", "pass"),
)

# Role-ish keys flipped during cookie tampering.
ROLE_KEYS = ("role", "admin", "is_admin", "isAdmin", "is_staff", "is_superuser")


def shannon_entropy(value: str) -> float:
    """Bits per character of the token's byte distribution."""
    if not value:
        return 0.0
    counts = {c: value.count(c) for c in set(value)}
    n = len(value)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def decode_cookie_value(raw: str) -> bytes:
    """URL-unquote, then base64-decode ONLY when the value is strictly base64
    (standard or URL-safe alphabet). Anything else comes back as raw bytes —
    a plain token must never be mangled by a permissive decoder."""
    text = unquote(raw)
    if re.fullmatch(r"[A-Za-z0-9+/_-]+={0,2}", text or "") and len(text) >= 4:
        normalized = text.replace("-", "+").replace("_", "/")
        for candidate in (normalized, normalized + "=", normalized + "=="):
            try:
                return base64.b64decode(candidate, validate=True)
            except (binascii.Error, ValueError):
                continue
    return text.encode("utf-8", "replace")


def detect_serialized(value: str) -> str | None:
    """Classify a cookie value as a serialized object blob, if it is one."""
    blob = decode_cookie_value(value)
    if blob.startswith(b"rO0AB") or b"\xac\xed\x00\x05" in blob[:8]:
        return "java"
    if blob.startswith(b"\x80\x04") or blob.startswith(b"\x80\x03") or b"c__builtin__" in blob[:64]:
        return "pickle"
    head = blob[:64].decode("latin-1", "replace")
    if re.match(r"^[Oa]:\d+:", head):
        return "php"
    return None


def auth_cookies(resp) -> list[tuple[str, str]]:
    """(name, value) pairs that look like session/auth cookies."""
    out: list[tuple[str, str]] = []
    for cookie in getattr(resp, "cookies", []) or []:
        if AUTH_COOKIE_RE.search(cookie.name):
            out.append((cookie.name, cookie.value or ""))
    if not out:
        for header in ("Set-Cookie", "set-cookie"):
            raw = resp.headers.get(header)
            if not raw:
                continue
            for part in raw.split(","):
                pair = part.split(";", 1)[0].strip()
                if "=" in pair:
                    name, _, value = pair.partition("=")
                    if AUTH_COOKIE_RE.search(name):
                        out.append((name.strip(), value.strip()))
    return out


def login_as_user(client, session, username: str, password: str,
                  endpoints: list[str] | None = None) -> bool:
    """Log in with operator-supplied credentials. Returns True on success.

    Tries discovered login endpoints first, then common path hints; JSON
    shapes before form-encoded. On success the session object holds the
    identity and token, exactly as after self-registration.
    """
    base = client.base_url.rstrip("/")
    paths: list[str] = []
    if session.login_url:
        paths.append(session.login_url)
    for ep in endpoints or []:
        if re.search(r"login|signin|authenticate|token", ep, re.I) and ep not in paths:
            paths.append(ep)
    for hint in LOGIN_PATH_HINTS:
        full = base + hint
        if full not in paths and hint not in paths:
            paths.append(hint)

    for path in paths:
        url = path if path.startswith("http") else base + path
        for user_field, pass_field in JSON_SHAPES:
            try:
                resp = client.post(url, json={user_field: username, pass_field: password})
            except Exception:
                continue
            if resp is None or not (200 <= resp.status_code < 300):
                continue
            token = None
            try:
                token = _extract_token(resp.json())
            except Exception:
                pass
            if token or auth_cookies(resp) or "success" in resp.text.lower():
                session.jwt = token
                session.username = username
                session.email = username if "@" in username else session.email
                session.password = password
                session.login_url = url
                session.authenticated = True
                return True
        try:
            resp = client.post(url, data={"username": username, "password": password})
        except Exception:
            continue
        if resp is not None and 200 <= resp.status_code < 400 and auth_cookies(resp):
            session.username = username
            session.password = password
            session.login_url = url
            session.authenticated = True
            return True
    return False
