"""Session-cookie attack surface: entropy, fixation, deserialization, tampering.

The helpers live in ``zeroday.authn``; this module turns them into
evidence-backed findings. The session cookie is often the least-reviewed part
of an app's auth design — a human pentester measures it before anything else.
"""

from __future__ import annotations

import base64
import json
import re

from ..attack import AttackContext, AttackModule, register
from ..authn import (ROLE_KEYS, auth_cookies, decode_cookie_value,
                     detect_serialized, shannon_entropy)
from ..findings import Evidence, Finding
from .access import DESERIAL_ERRORS, PICKLE_BLOB


@register
class SessionSecurity(AttackModule):
    name = "session_security"
    description = ("Session-cookie attack surface: token entropy (brute force), "
                   "fixation, serialized-object cookies (deserialization), "
                   "role-claim tampering.")
    category = "identification-and-authentication"
    owasp = ["A07", "A08", "A01"]
    default_severity = "high"

    def run(self, ctx: AttackContext) -> list[Finding]:
        findings: list[Finding] = []
        base = ctx.client.base_url.rstrip("/")
        resp = ctx.client.get(base + "/")
        if resp is None:
            return findings
        cookies = auth_cookies(resp)
        for name, value in cookies:
            if not value:
                continue
            findings.extend(self._entropy_check(name, value, base, resp))
            findings.extend(self._serialized_check(ctx, name, value, base))
            findings.extend(self._tamper_check(ctx, name, value, base))
        findings.extend(self._fixation_check(ctx, base, cookies))
        return findings

    # ------------------------------------------------------------- entropy
    def _entropy_check(self, name: str, value: str, base: str, resp) -> list[Finding]:
        ent = shannon_entropy(value)
        strength = ent * len(value)
        if len(value) >= 16 and ent >= 3.0:
            return []  # plausible CSPRNG token; no finding, no noise
        return [Finding(
            title="Weak session token (brute-force feasible)",
            severity="high",
            category="identification-and-authentication",
            endpoint=base + "/",
            description=(
                f"Session cookie `{name}` is {len(value)} chars with "
                f"{ent:.2f} bits/char entropy ({strength:.0f} bits total). "
                "A token this small/predictable can be brute-forced or "
                "guessed, hijacking any user's session without credentials."
            ),
            remediation="Issue session IDs from a CSPRNG with at least 128 bits "
                        "of entropy; rotate on login and privilege change.",
            evidence=Evidence(method="GET", url=base + "/", status=resp.status_code,
                              response_headers=dict(resp.headers), response_body=resp.text),
            confidence="confirmed",
            tags=["session", "brute-force", "a07"],
        )]

    # -------------------------------------------------------- deserialization
    def _serialized_check(self, ctx: AttackContext, name: str, value: str,
                          base: str) -> list[Finding]:
        kind = detect_serialized(value)
        if kind is None:
            return []
        # Tamper: replace the blob and see whether the server tries to
        # deserialize it (error oracle upgrades suspected -> confirmed).
        tampered = ctx.client.post(
            base + "/", data=PICKLE_BLOB,
            headers={"Content-Type": "application/octet-stream",
                     "Cookie": f"{name}={PICKLE_BLOB}"})
        confirmed = tampered is not None and any(
            re.search(p, tampered.text, re.I) for p in DESERIAL_ERRORS)
        return [Finding(
            title=("Insecure deserialization via session cookie"
                   if confirmed else "Serialized object in session cookie"),
            severity="high" if confirmed else "medium",
            category="software-and-data-integrity",
            endpoint=base + "/",
            description=(
                f"Session cookie `{name}` holds a {kind}-serialized object. "
                + ("Tampering it triggered a server-side deserialization error — "
                   "the application deserializes the cookie on every request, a "
                   "direct RCE primitive (Java ysoserial / PHP phar / pickle)."
                   if confirmed else
                   "If the server deserializes it without integrity protection, "
                   "the cookie is an RCE/object-injection primitive.")
            ),
            remediation="Never place serialized objects in client-visible cookies; "
                        "use opaque server-side session IDs or signed JSON (JWT "
                        "with verified signature).",
            evidence=Evidence(
                method="POST", url=base + "/",
                status=tampered.status_code if tampered else 0,
                response_headers=dict(tampered.headers) if tampered else {},
                response_body=tampered.text if tampered else ""),
            confidence="confirmed" if confirmed else "suspected",
            tags=["deserialization", "session", "cookie", "a08"],
        )]

    # ------------------------------------------------------------ tampering
    def _tamper_check(self, ctx: AttackContext, name: str, value: str,
                      base: str) -> list[Finding]:
        blob = decode_cookie_value(value)
        try:
            claims = json.loads(blob.decode("utf-8", "replace"))
        except (ValueError, UnicodeDecodeError):
            return []
        if not isinstance(claims, dict):
            return []
        key = next((k for k in ROLE_KEYS if k in claims), None)
        if key is None:
            return []
        flipped = dict(claims)
        flipped[key] = "admin" if isinstance(claims[key], str) else (
            True if isinstance(claims[key], bool) else 1)
        cookie = base64.b64encode(json.dumps(flipped).encode()).decode()
        gated = next((e for e in ctx.endpoints
                      if re.search(r"admin|account|user|profile|dashboard", e, re.I)),
                     "/")
        url = base + (gated if gated.startswith("/") else "/")
        original = ctx.client.get(url, headers={"Cookie": f"{name}={value}"})
        forged = ctx.client.get(url, headers={"Cookie": f"{name}={cookie}"})
        if original is None or forged is None:
            return []
        if original.status_code in (401, 403) and forged.status_code == 200:
            return [Finding(
                title="Privilege escalation via session-cookie tampering",
                severity="critical",
                category="broken-access-control",
                endpoint=url,
                description=(
                    f"Session cookie `{name}` is client-readable JSON carrying a "
                    f"`{key}` claim with no integrity check. Flipping "
                    f"`{key}` to {flipped[key]!r} turned a {original.status_code} "
                    f"into 200 on {url} — any user can mint an admin session."
                ),
                remediation="Sign session claims (HMAC/JWT with verified signature) "
                            "or keep authorization state server-side only.",
                evidence=Evidence(method="GET", url=url, status=forged.status_code,
                                  response_headers=dict(forged.headers),
                                  response_body=forged.text),
                confidence="confirmed",
                tags=["session", "privesc", "cookie-tampering", "a01"],
            )]
        return []

    # ------------------------------------------------------------- fixation
    def _fixation_check(self, ctx: AttackContext, base: str,
                        pre_cookies: list[tuple[str, str]]) -> list[Finding]:
        sess = getattr(ctx, "session", None)
        username = getattr(sess, "email", None) or getattr(sess, "username", None)
        password = getattr(sess, "password", None)
        if not (sess and getattr(sess, "authenticated", False) and username and password):
            return []
        if not pre_cookies:
            return []
        login_url = getattr(sess, "login_url", None) or base + "/rest/user/login"
        try:
            resp = ctx.client.post(login_url,
                                   json={"email": username, "password": password})
        except Exception:
            return []
        if resp is None:
            return []
        post = dict(auth_cookies(resp))
        for name, pre_value in pre_cookies:
            post_value = post.get(name)
            if post_value and post_value == pre_value:
                return [Finding(
                    title="Session fixation (token not rotated at login)",
                    severity="high",
                    category="identification-and-authentication",
                    endpoint=login_url,
                    description=(
                        f"Session cookie `{name}` is identical before and after "
                        "authentication. An attacker can plant a known token in a "
                        "victim's browser (XSS, sub-domain, physical) and hijack "
                        "the authenticated session after the victim logs in."
                    ),
                    remediation="Rotate the session token on every authentication "
                                "and privilege change.",
                    evidence=Evidence(method="POST", url=login_url,
                                      status=resp.status_code,
                                      response_headers=dict(resp.headers),
                                      response_body=resp.text),
                    confidence="confirmed",
                    tags=["session", "fixation", "a07"],
                )]
        return []
