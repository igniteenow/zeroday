"""WAF / anti-bot posture assessment and evidence-based bypass proof.

``waf.py`` detects the vendor; this module answers the question a human
pentester asks next: *is it actually in the way, and can we get past it?*

* Detects active challenges (Cloudflare Turnstile / JS challenge, Akamai
  Bot Manager, Incapsula) from block pages, challenge markers and cookies.
* Attempts the classic header-spoof bypasses (loopback X-Forwarded-For /
  X-Originating-IP / X-Real-IP, browser User-Agent rotation) — a bypass is
  reported CONFIRMED only when the response actually flips from block to
  content. No flip, no claim.
* When a real anti-bot challenge is active and headers don't help, it says
  so honestly: the headless-browser path is the fallback, and the finding
  records exactly what stood in front of the agent.
"""

from __future__ import annotations

from ..attack import AttackContext, AttackModule, register
from ..findings import Evidence, Finding

_BROWSER_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
               "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36")

# (marker, challenge label) — matched case-insensitively against body+cookies.
_CHALLENGE_MARKERS = (
    ("cf-turnstile", "Cloudflare Turnstile"),
    ("challenges.cloudflare.com", "Cloudflare JS challenge"),
    ("challenge-platform", "Cloudflare challenge platform"),
    ("checking your browser", "Cloudflare browser check"),
    ("attention required! | cloudflare", "Cloudflare block page"),
    ("_abck", "Akamai Bot Manager"),
    ("akam/", "Akamai"),
    ("incapsula", "Incapsula"),
    ("x-cdn", "Imperva/Incapsula"),
)

_BLOCKED_STATUSES = (401, 403, 406, 409, 429, 503)

_BYPASS_HEADER_SETS = (
    {"X-Forwarded-For": "127.0.0.1"},
    {"X-Originating-IP": "127.0.0.1"},
    {"X-Real-IP": "127.0.0.1"},
    {"X-Forwarded-For": "127.0.0.1", "X-Originating-IP": "127.0.0.1",
     "X-Real-IP": "127.0.0.1"},
    {"User-Agent": _BROWSER_UA},
)


def detect_challenge(body: str, cookie_names: list[str]) -> str | None:
    """Label the active anti-bot challenge, if any, from body + cookies."""
    haystack = body.lower() + " " + " ".join(n.lower() for n in cookie_names)
    for marker, label in _CHALLENGE_MARKERS:
        if marker in haystack:
            return label
    return None


@register
class WAFBypass(AttackModule):
    name = "waf_bypass"
    description = ("WAF/anti-bot posture: Cloudflare/Akamai challenge detection "
                   "and header-spoof bypass proof (confirmed only on a real flip).")
    category = "security-misconfiguration"
    owasp = ["A05"]
    default_severity = "medium"

    def run(self, ctx: AttackContext) -> list[Finding]:
        base = ctx.client.base_url.rstrip("/")
        url = base + "/"
        resp = ctx.client.get(url)
        if resp is None:
            return []
        cookie_names = [c.name for c in getattr(resp, "cookies", []) or []]
        challenge = detect_challenge(resp.text or "", cookie_names)
        blocked = resp.status_code in _BLOCKED_STATUSES or challenge is not None
        if not blocked:
            return []

        findings: list[Finding] = []
        for headers in _BYPASS_HEADER_SETS:
            flipped = ctx.client.get(url, headers=headers)
            if (flipped is not None and 200 <= flipped.status_code < 300
                    and flipped.text and flipped.text != resp.text):
                findings.append(Finding(
                    title="WAF bypass via header spoofing",
                    severity="high",
                    category="security-misconfiguration",
                    endpoint=url,
                    description=(
                        f"The edge blocks the default posture ({resp.status_code}) "
                        f"but serves content when {dict(headers)} is sent "
                        f"({flipped.status_code}). Origin/loopback trust or "
                        "user-agent allowlisting lets any client walk straight "
                        "past the WAF rule set."
                    ),
                    remediation="Enforce WAF rules regardless of X-Forwarded-* "
                                "headers; never trust client-supplied loopback "
                                "addresses; pin trusted proxies at the edge.",
                    evidence=Evidence(method="GET", url=url,
                                      status=flipped.status_code,
                                      response_headers=dict(flipped.headers),
                                      response_body=flipped.text),
                    confidence="confirmed",
                    tags=["waf", "bypass", "a05"],
                ))
                break

        if challenge is not None:
            findings.append(Finding(
                title=f"Active anti-bot challenge: {challenge}",
                severity="info",
                category="security-misconfiguration",
                endpoint=url,
                description=(
                    f"{challenge} is actively gating requests "
                    f"(status {resp.status_code}). Automated probing from this "
                    "client may be challenged; the headless-browser path "
                    "(playwright) is the fallback for challenge-gated surface. "
                    "Recorded so the report reflects what the agent could and "
                    "could not reach."
                ),
                remediation="Ensure challenge policies don't substitute for real "
                            "controls; review bypass vectors above.",
                evidence=Evidence(method="GET", url=url, status=resp.status_code,
                                  response_headers=dict(resp.headers),
                                  response_body=resp.text),
                confidence="suspected",
                tags=["waf", "anti-bot", "a05"],
            ))
        return findings
