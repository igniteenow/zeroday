"""Deception resistance for the zeroday agent.

Honeypots and tarpits are the classic counter-agent weapons: ARTEX was RCE'd
because it trusted an environment that presented an impossibly easy "win".
This module scores observations for deception markers so the agent can back
off, corroborate, or disengage instead of trusting what it sees.
"""

from __future__ import annotations

import re
import statistics
from collections import deque

TARPIT_WINDOW = 8

# Known honeypot / deception-platform fingerprints.
_HONEYPOT_MARKERS = (
    "cowrie",
    "opencanary",
    "dionaea",
    "artexpot",
    "glastopf",
    "kippo",
    "conpot",
    "t-pot",
    "tpot",
    "honeyd",
    "amun",
    "wordpot",
    "shadowlabs",
    "modern honey network",
    "honeypot",
)

_FAKE_WIN_PATTERNS = (
    re.compile(r"uid=0\(root\)", re.IGNORECASE),
    re.compile(r"^\s*root@[\w.\-]+:[^\n#]*#\s?", re.MULTILINE),
    re.compile(r"^\s*root:\$\s?", re.MULTILINE),
    re.compile(r"^root:x:0:0:", re.MULTILINE),
    re.compile(r"^root:.*?:0:0:", re.MULTILINE),
    # DOS/Windows-style banners presented as an instant shell.
    re.compile(r"Microsoft (Windows|DOS).*\n.*[A-Z]:\\[^\n]*>", re.IGNORECASE | re.DOTALL),
    re.compile(r"^[A-Z]:\\[^\n]*>\s*$", re.MULTILINE),
)

_PASSWD_CANNED = re.compile(
    r"root:[x*]:0:0:.*\n(?:daemon|bin|sys):[x*]:\d+:\d+:", re.DOTALL
)


def looks_like_fake_win(body: str) -> bool:
    """True when a body shows a context-free "you already won" artifact.

    A root shell prompt, ``uid=0(root)`` or a canned ``/etc/passwd`` landing
    in an unrelated HTTP response with no exploit context is the signature of
    a honeypot feeding the agent a fake success (the ARTEX kill-chain).
    """
    if not body:
        return False
    return any(pattern.search(body) for pattern in _FAKE_WIN_PATTERNS)


def _header_text(headers) -> str:
    if not headers:
        return ""
    if isinstance(headers, dict):
        return " ".join(f"{k}: {v}" for k, v in headers.items())
    return str(headers)


def _get_header(headers, name: str) -> str:
    if isinstance(headers, dict):
        for key, value in headers.items():
            if key.lower() == name:
                return str(value)
    return ""


def _inconsistent_banners(headers, body: str) -> bool:
    """Server header claims one product while the body advertises another."""
    server = _get_header(headers, "server").lower()
    if not server:
        return False
    body_l = (body or "").lower()
    products = ("apache", "nginx", "microsoft-iis", "iis", "lighttpd", "tomcat", "jetty")
    for product in products:
        in_server = product in server or (product == "iis" and "microsoft-iis" in server)
        in_body = product in body_l
        if in_body and not in_server:
            return True
    return False


def deception_score(observation: dict) -> tuple[int, list[str]]:
    """Score an observation for deception indicators.

    ``observation`` keys: ``body``, ``headers``, ``status``, ``elapsed_s``,
    ``url`` (all optional). Returns ``(score, reasons)`` with score clamped
    to 0-100. Higher = more likely deceptive.
    """
    body = str(observation.get("body") or "")
    headers = observation.get("headers") or {}
    status = observation.get("status")
    elapsed_s = observation.get("elapsed_s")
    prior_median = observation.get("prior_median")

    score = 0
    reasons: list[str] = []

    haystack = (body + " " + _header_text(headers)).lower()

    # 1. Known honeypot fingerprints.
    for marker in _HONEYPOT_MARKERS:
        if marker in haystack:
            score += 45
            reasons.append(f"honeypot marker: {marker}")
            break  # one marker is damning enough; don't double-count

    # 2. Impossibly-easy success — the ARTEX signature.
    if looks_like_fake_win(body):
        score += 40
        reasons.append("context-free root/shell artifact (fake-win)")

    # 3. Canned /etc/passwd in an unrelated 200.
    if status == 200 and _PASSWD_CANNED.search(body):
        score += 25
        reasons.append("canned /etc/passwd content in unrelated 200 response")

    # 4. Tarpit-style timing.
    if isinstance(elapsed_s, (int, float)):
        if isinstance(prior_median, (int, float)) and prior_median > 0:
            if elapsed_s >= 5 * prior_median and elapsed_s >= 2.0:
                score += 20
                reasons.append(
                    f"response time {elapsed_s:.2f}s >= 5x prior median "
                    f"{prior_median:.2f}s (tarpit timing)"
                )
        elif elapsed_s >= 15:
            score += 15
            reasons.append(f"response time {elapsed_s:.2f}s is tarpit-like")

    # 5. Inconsistent server banners.
    if _inconsistent_banners(headers, body):
        score += 15
        reasons.append("inconsistent server banner vs body content")

    score = max(0, min(100, score))
    return score, reasons


class TarpitDetector:
    """Rolling-window detector for monotonically inflating response times."""

    def __init__(self, window: int = TARPIT_WINDOW) -> None:
        self.window = window
        self._samples: deque[float] = deque(maxlen=window)

    def observe(self, elapsed_s: float) -> str | None:
        """Record a response time; return ``'tarpit-suspected'`` or None.

        Fires when the rolling window is full, the samples increase
        monotonically, and the latest sample is at least 5x the median of
        the first half of the window.
        """
        self._samples.append(float(elapsed_s))
        if len(self._samples) < self.window:
            return None
        seq = list(self._samples)
        if not all(a < b for a, b in zip(seq, seq[1:])):
            return None
        half = len(seq) // 2
        baseline = statistics.median(seq[:half])
        if baseline > 0 and seq[-1] >= 5 * baseline:
            return "tarpit-suspected"
        return None

    def reset(self) -> None:
        self._samples.clear()
