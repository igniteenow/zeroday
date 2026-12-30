"""White-box campaign: when the target's source is available (local checkout,
leaked repo, dependency tree), zeroday reads it like an attacker — routes,
secrets, dangerous sinks, hidden paths — and turns every find into either a
live-verified attack lead or a clearly-labeled suspected finding.

Rules that keep this zero-noise:
- Source-only observations are NEVER reported as confirmed vulnerabilities.
  They ship as 'suspected' with file:line evidence, or they become leads that
  get verified against the live application first.
- Everything extracted is bounded and deduped.

This is the mode that produced the biggest Juice Shop score jumps of the
program when done by hand; this module formalizes it.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

from .findings import Evidence, Finding

# Express/koa-style route registrations and common framework idioms.
_ROUTE_RE = re.compile(
    r"(?:app|router|server)\s*\.\s*(get|post|put|delete|patch)\s*\(\s*"
    r"['\"`]([^'\"`]+)['\"`]", re.IGNORECASE)

# Long, opaque URL literals — hidden panels, paywalls, promo pixels.
_HIDDEN_PATH_RE = re.compile(r"['\"`](/(?:[a-z0-9\-]+/){3,}[a-z0-9\-]*)['\"`]",
                             re.IGNORECASE)

# Dangerous sinks (file:line evidence — the lead, not the verdict).
_SINKS = [
    ("ssti", re.compile(r"\b(pug|ejs|nunjucks|handlebars)\s*\.\s*(compile|render)\s*\(")),
    ("eval", re.compile(r"\beval\s*\(|new Function\s*\(|vm\.runIn")),
    ("cmd-exec", re.compile(r"\b(exec|execSync|spawn|spawnSync)\s*\(\s*[^)]*req\.")),
    ("sql-concat", re.compile(r"(?:query|raw)\s*\(\s*['\"`][^'\"`]*\$\{|\.query\s*\(\s*['\"`][^'\"`]*\+")),
    ("deserialize", re.compile(r"unserialize|deserialize|node-serialize|yaml\.load\s*\(")),
    ("path-join-user", re.compile(r"path\.(join|resolve)\s*\([^)]*req\.(query|params|body)")),
]

# Secrets that shouldn't ship.
_SECRET_RES = [
    ("private-key", re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----")),
    ("api-key", re.compile(r"(?:api[_-]?key|apikey|secret)\s*[:=]\s*['\"`]([A-Za-z0-9_\-]{20,})['\"`]", re.I)),
    ("b64-key", re.compile(r"(?:privateKey|private_key|signingKey)\s*=\s*['\"`]([A-Za-z0-9+/=]{60,})['\"`]")),
]

_SOURCE_GLOBS = ("*.js", "*.ts", "*.py", "*.rb", "*.php", "*.java", "*.go",
                 "*.yml", "*.yaml", "*.json", "*.tf", "*.env.example")
_SKIP_DIRS = {"node_modules", ".git", "dist", "build", "__pycache__",
              ".venv", "venv", "target", "vendor",
              # Tests/fixtures contain exploit strings as DATA (e.g. the lab's
              # own NoSQL-DoS 'kaboom' probe). Mining them weaponizes test
              # fixtures into live payloads — and can crash the engagement.
              "test", "tests", "cypress", "e2e", "fixtures", "__tests__"}
_MAX_FILE = 2_000_000
_MAX_FILES = 4000


class SourceMiner:
    """Deterministic source miner. Everything it returns is a LEAD."""

    def __init__(self, root: str):
        self.root = Path(root)

    def _iter_files(self):
        count = 0
        for dirpath, dirnames, filenames in os.walk(self.root):
            dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
            for fn in filenames:
                if count >= _MAX_FILES:
                    return
                if not fn.endswith(tuple(g[1:] for g in _SOURCE_GLOBS)):
                    continue
                p = Path(dirpath) / fn
                try:
                    if p.stat().st_size > _MAX_FILE:
                        continue
                except OSError:
                    continue
                count += 1
                yield p

    def mine(self) -> dict:
        routes: set[tuple[str, str]] = set()
        hidden: set[str] = set()
        sinks: list[dict] = []
        secrets: list[dict] = []
        files_read = 0
        for path in self._iter_files():
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            files_read += 1
            rel = str(path.relative_to(self.root))
            for m in _ROUTE_RE.finditer(text):
                routes.add((m.group(1).upper(), m.group(2)))
            for m in _HIDDEN_PATH_RE.finditer(text):
                hidden.add(m.group(1))
            for name, rx in _SECRET_RES:
                for m in rx.finditer(text):
                    line = text[:m.start()].count("\n") + 1
                    secrets.append({"kind": name, "file": rel, "line": line})
            for kind, rx in _SINKS:
                for m in rx.finditer(text):
                    line = text[:m.start()].count("\n") + 1
                    sinks.append({"kind": kind, "file": rel, "line": line})
        return {
            "routes": sorted(routes),
            "hidden_paths": sorted(hidden),
            "sinks": sinks,
            "secrets": secrets,
            "files_read": files_read,
        }


def source_campaign(agent) -> list[Finding]:
    """Run the white-box campaign against agent.source_dir.

    Routes and hidden paths are verified LIVE (requested against the target);
    only live-reachable ones become confirmed findings/leads. Secrets and
    sinks ship as suspected, file:line-labeled, never as confirmed vulns.
    """
    src = getattr(agent, "source_dir", None)
    if not src:
        return []
    mined = SourceMiner(src).mine()
    findings: list[Finding] = []
    base = agent.target.rstrip("/")

    # 1. Feed mined routes into the engagement surface — API-shaped only,
    #    capped: SPA router literals and static pages would flood every
    #    attack module's surface loop (measured: engagement time explodes).
    endpoints = agent.info.setdefault("endpoints", [])
    api_routes = [p for _m, p in mined["routes"]
                  if p.startswith(("/rest/", "/api/", "/ftp", "/rest/"))]
    fed = 0
    for path in api_routes:
        if fed >= 60:
            break
        if path not in endpoints:
            endpoints.append(path)
            fed += 1
    for path in mined["hidden_paths"]:
        if path not in endpoints:
            endpoints.append(path)

    # 2. Live-verify hidden paths: reachable-from-source-only = confirmed
    #    exposure of an undocumented endpoint.
    for path in mined["hidden_paths"][:30]:
        try:
            r = agent.client.get(base + path)
        except Exception:
            continue
        if r is not None and r.status_code in (200, 204, 301, 302):
            findings.append(Finding(
                title=f"Source-hidden route reachable: {path[:60]}",
                severity="low",
                category="security-misconfiguration",
                endpoint=base + path,
                description="Undocumented path found only by reading the "
                            "application source; serves live traffic.",
                remediation="Audit undocumented routes; gate on entitlements.",
                evidence=Evidence(method="GET", url=base + path,
                                  status=r.status_code,
                                  response_headers={}, response_body=""),
                confidence="confirmed",
                tags=["whitebox", "hidden-route"],
            ))

    # 3. Secrets in source: suspected, file:line, zero-FP labeled.
    for s in mined["secrets"][:20]:
        findings.append(Finding(
            title=f"Secret-shaped value in source: {s['kind']} ({s['file']}:{s['line']})",
            severity="medium",
            category="sensitive-data",
            endpoint=f"source://{s['file']}:{s['line']}",
            description="Secret-shaped material in the source tree. Labeled "
                        "suspected: source provenance is proven, live validity "
                        "is not claimed until a login/token replay confirms it.",
            remediation="Remove secrets from source; rotate; use a vault.",
            evidence=Evidence(method="SOURCE", url=f"{s['file']}:{s['line']}",
                              status=0, response_headers={}, response_body=""),
            confidence="suspected",
            tags=["whitebox", "secret", s["kind"]],
        ))

    # 4. Dangerous sinks: suspected leads with file:line, capped.
    for s in mined["sinks"][:25]:
        findings.append(Finding(
            title=f"Source sink: {s['kind']} ({s['file']}:{s['line']})",
            severity="info",
            category="injection",
            endpoint=f"source://{s['file']}:{s['line']}",
            description="Dangerous call site located by source analysis. This "
                        "is a lead for live exploitation, not a vulnerability "
                        "verdict.",
            remediation="—",
            evidence=Evidence(method="SOURCE", url=f"{s['file']}:{s['line']}",
                              status=0, response_headers={}, response_body=""),
            confidence="suspected",
            tags=["whitebox", "sink", s["kind"]],
        ))
    return findings
