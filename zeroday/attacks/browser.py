"""Client-side attack modules, driven by the headless browser.

DOM XSS (execution-proven), client-side storage secrets, and JS-triggered open
redirects. Every module is fail-closed: if the browser is unavailable, it
returns no findings and the rest of the engagement continues.
"""

from __future__ import annotations

from ..attack import AttackContext, AttackModule, register
from ..findings import Finding


@register
class DomXSS(AttackModule):
    name = "dom_xss"
    description = "DOM XSS with browser-execution proof (innerHTML/document.write sinks)."
    category = "injection"
    owasp = ["A03"]
    default_severity = "critical"

    def run(self, ctx: AttackContext) -> list[Finding]:
        if ctx.browser is None:
            return []
        return ctx.browser.detect_dom_xss(ctx.surface)


@register
class ClientSecrets(AttackModule):
    name = "client_secrets"
    description = "Secrets leaked in localStorage/sessionStorage/cookies."
    category = "identification-and-authentication"
    owasp = ["A02"]
    default_severity = "high"

    def run(self, ctx: AttackContext) -> list[Finding]:
        if ctx.browser is None:
            return []
        pages = [ctx.client.base_url + "/"]
        # A login/register route often drops tokens into storage.
        for p in ("/login", "/register", "/account", "/profile"):
            pages.append(ctx.client.base_url + p)
        return ctx.browser.scan_client_secrets(pages)


@register
class ClientRedirect(AttackModule):
    name = "client_redirect"
    description = "Client-side open redirect via JS navigation."
    category = "broken-access-control"
    owasp = ["A01"]
    default_severity = "medium"

    def run(self, ctx: AttackContext) -> list[Finding]:
        if ctx.browser is None:
            return []
        return ctx.browser.detect_client_redirect(ctx.surface)
