"""Authenticated-session manager.

Most real, high-impact vulnerabilities (JWT forging, authenticated IDOR,
privilege escalation, admin panels) are unreachable to an unauthenticated
scanner. This module performs best-effort **self-registration** and **login**
against discovered auth endpoints, then holds the resulting cookies and JWT so
attack modules can replay authenticated requests.

Fail-closed and bounded: it probes a small set of common field shapes and
stops at the first success. It never guesses real users' credentials — it only
registers its own throwaway account and logs in as itself.
"""

from __future__ import annotations

import json
import re
import secrets
import string

from .http_client import HttpClient

# Field shapes tried for registration, most-specific first.
_REGISTER_SHAPES = [
    ["email", "password", "passwordRepeat"],
    ["email", "password"],
    ["username", "password"],
    ["email", "username", "password", "passwordRepeat"],
]

# Auth endpoints matched by path.
_REGISTER_RE = re.compile(r"register|signup|users", re.I)
_LOGIN_RE = re.compile(r"login|signin|authenticate|token", re.I)
_USER_FIELDS = re.compile(r"email|username|user|name|login", re.I)
_PASS_FIELDS = re.compile(r"pass|pwd|secret", re.I)

# Keys a login response may carry the JWT under.
_TOKEN_KEYS = ("token", "access_token", "accessToken", "id_token", "jwt",
               "authentication", "data")


def _rand_email() -> str:
    suffix = "".join(secrets.choice(string.ascii_lowercase + string.digits) for _ in range(10))
    return f"robo.{suffix}@robo-test.local"


def _extract_token(obj) -> str | None:
    """Recursively find a JWT-looking value in a login response body."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in _TOKEN_KEYS and isinstance(v, str) and v.count(".") == 2:
                return v
            if isinstance(v, (dict, list)):
                r = _extract_token(v)
                if r:
                    return r
    elif isinstance(obj, list):
        for v in obj:
            r = _extract_token(v)
            if r:
                return r
    return None


class Session:
    """Holds an authenticated session (cookies + JWT) for replay."""

    def __init__(self, client: HttpClient):
        self.client = client
        self.jwt: str | None = None
        self.email: str | None = None
        self.password: str | None = None
        self.username: str | None = None
        self.authenticated = False
        self.register_url: str | None = None
        self.login_url: str | None = None

    # -------------------------------------------------------------- queries

    @property
    def auth_headers(self) -> dict[str, str]:
        h: dict[str, str] = {}
        if self.jwt:
            h["Authorization"] = f"Bearer {self.jwt}"
        return h

    def cookie_header(self, token: str | None = None) -> dict[str, str]:
        """Cookie auth header (many SPAs send the JWT as `token=<jwt>`)."""
        tok = token or self.jwt
        if tok:
            return {"Cookie": f"token={tok}"}
        return {}

    def apply_to_client(self) -> None:
        """Persist the session's auth cookie onto the shared client session so
        every subsequent request is authenticated automatically."""
        if not self.jwt:
            return
        try:
            # Best-effort: set the common `token` cookie on the host. Requests'
            # cookie jar is host-scoped, so this only ever touches our target.
            from urllib.parse import urlsplit
            host = urlsplit(self.client.base_url).hostname or ""
            self.client.session.cookies.set("token", self.jwt, domain=host, path="/")
        except Exception:
            pass

    def _post_json(self, url: str, body: dict):
        return self.client.post(url, json=body)

    # ------------------------------------------------------------ discovery

    def _register_candidates(self, surface: list[dict], endpoints: list[str]) -> list[str]:
        cands: list[str] = []
        for s in surface:
            path = s.get("path", "")
            if s.get("method", "GET").upper() == "POST" and _REGISTER_RE.search(path):
                cands.append(path)
        for ep in endpoints:
            if _REGISTER_RE.search(ep) and ep not in cands:
                cands.append(ep)
        return cands

    def _login_candidates(self, surface: list[dict], endpoints: list[str]) -> list[str]:
        cands: list[str] = []
        for s in surface:
            path = s.get("path", "")
            if s.get("method", "GET").upper() == "POST" and _LOGIN_RE.search(path):
                cands.append(path)
        for ep in endpoints:
            if _LOGIN_RE.search(ep) and ep not in cands:
                cands.append(ep)
        return cands

    # ------------------------------------------------------------- attempt

    def attempt(self, surface: list[dict], endpoints: list[str]) -> "Session":
        """Best-effort self-registration then login; sets `authenticated` on success."""
        if self.authenticated:
            return self

        # Fetch security questions (Juice Shop-style) if exposed, for the
        # register body's required fields.
        security_question = None
        for ep in endpoints:
            if re.search(r"security[_-]?question", ep, re.I):
                r = self.client.get(self.client.base_url + "/" + ep.lstrip("/"))
                if r is not None and r.status_code == 200:
                    try:
                        data = r.json()
                        qs = data.get("data", data) if isinstance(data, dict) else data
                        if isinstance(qs, list) and qs:
                            security_question = qs[0]
                    except Exception:
                        pass
                break

        email = _rand_email()
        password = "R0boTest!" + "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(8))

        # 1. Register.
        for path in self._register_candidates(surface, endpoints)[:4]:
            url = self.client.base_url + "/" + path.lstrip("/")
            for shape in _REGISTER_SHAPES:
                body = {k: (email if _USER_FIELDS.search(k) else password) for k in shape}
                body.setdefault("email", email)
                body.setdefault("password", password)
                if "passwordRepeat" in shape:
                    body["passwordRepeat"] = password
                if security_question and "security" not in body:
                    body["securityQuestion"] = security_question
                    body["securityAnswer"] = "answer"
                r = self._post_json(url, body)
                if r is None:
                    continue
                if 200 <= r.status_code < 300:
                    # Some APIs return the token directly on register.
                    tok = _extract_token(r.json() if _is_json(r) else {})
                    if tok:
                        self.jwt = tok
                    self.email = email
                    self.password = password
                    self.username = body.get("username", email)
                    self.register_url = url
                    break
            if self.email:
                break

        # 2. Login (get the JWT even if register didn't return one).
        if not self.email:
            self.email, self.password = email, password
        for path in self._login_candidates(surface, endpoints)[:4]:
            url = self.client.base_url + "/" + path.lstrip("/")
            for body in ({"email": self.email, "password": self.password},
                         {"username": self.email, "password": self.password}):
                r = self._post_json(url, body)
                if r is None:
                    continue
                if r.status_code < 300:
                    try:
                        tok = _extract_token(r.json())
                    except Exception:
                        tok = None
                    if tok:
                        self.jwt = tok
                    self.login_url = url
                    self.authenticated = True
                    break
            if self.authenticated:
                break

        if self.jwt and not self.authenticated:
            # A JWT is held even if we never observed a clean login; treat it
            # as authenticated for the purposes of token-forging tests.
            self.authenticated = True
        return self


def _is_json(resp) -> bool:
    ct = (resp.headers.get("Content-Type") or "")
    return "json" in ct.lower()
