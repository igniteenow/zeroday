"""Research engine — zeroday knows HOW and WHEN to research, like a senior hacker.

A script kiddie fires payloads. A senior hacker first asks: *what is this
thing, and what is it already known to suffer from?* This module codifies
that instinct:

**When to research** (each trigger records its reason — decisions must be
auditable, never vibes):

1. ``versioned-component`` — the fingerprint carries a product+version
   (``nginx 1.18.0``, ``Apache 2.4.49``). Known software at a known version
   has known CVEs; look them up before firing a single payload.
2. ``impact-extracted`` — an exploit chain exfiltrated a version string from
   inside (e.g. a database banner). That is ground truth worth a CVE lookup —
   the tiny bug (SQLi) now points at the big one (a known RCE in that build).
3. ``technique-uncharted`` — a confirmed finding's technique has no local
   skill yet; research the escalation path in the skill library + knowledge
   store before the chain phase runs.
4. ``converged-empty`` — every wave ran and nothing confirmed. **Never
   assume safe**: absence of findings triggers *more* research (stack-known
   techniques, historical findings on similar stacks), not a clean bill.

**How to research**:

- CVEs: NVD API v2 keyword search, bounded (max ``MAX_LOOKUPS`` per
  engagement, short timeout), cached 7 days in the knowledge store.
  Fully fail-closed: offline ⇒ the trigger is recorded as ``unavailable``
  and the engagement continues — research augments, never gates.
- Local: the skill library and the knowledge store are searched first —
  the cheapest intelligence is what zeroday already learned.

Research output feeds the decision engine as hypotheses (CVE class → attack
module), so reading about a bug and hunting for it are one motion.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
MAX_LOOKUPS = 3
CACHE_TTL_S = 7 * 86400.0

# Product+version in a fingerprint token, e.g. "nginx 1.18.0", "PHP/8.1.2",
# "Apache/2.4.49 (Ubuntu)". Version must be real digits, not a bare name.
_VERSIONED = re.compile(r"([a-zA-Z][a-zA-Z0-9_\-\.\+ ]{1,40}?)[/ ]v?(\d+(?:\.\d+){1,3})")

# CVE description keywords -> attack module names. Research becomes a hunt.
_CVE_CLASS_HINTS: list[tuple[re.Pattern, str, str]] = [
    (re.compile(r"sql injection", re.I), "sqli", "known SQL injection in this component version"),
    (re.compile(r"remote code execution|command injection", re.I), "command_injection", "known RCE in this component version"),
    (re.compile(r"cross-site scripting|\bxss\b", re.I), "reflected_xss", "known XSS in this component version"),
    (re.compile(r"path traversal|directory traversal|file inclusion", re.I), "path_traversal", "known traversal in this component version"),
    (re.compile(r"server-side request forgery|\bssrf\b", re.I), "ssrf", "known SSRF in this component version"),
    (re.compile(r"deserialization", re.I), "deserialization", "known deserialization flaw in this component version"),
    (re.compile(r"xml external entity|\bxxe\b", re.I), "xxe", "known XXE in this component version"),
    (re.compile(r"authentication bypass|default (password|credentials)", re.I), "default_credentials", "known auth bypass in this component version"),
    (re.compile(r"information disclosure|sensitive data", re.I), "sensitive_data", "known info disclosure in this component version"),
]


@dataclass
class ResearchNote:
    """One research action: what was looked up, why, and what it yielded."""
    trigger: str            # why the agent researched (auditable decision)
    query: str
    source: str             # nvd | skills | knowledge
    hits: list[dict] = field(default_factory=list)   # cve ids, skill names, ...
    status: str = "ok"      # ok | empty | unavailable | cached

    def as_dict(self) -> dict:
        return {"trigger": self.trigger, "query": self.query, "source": self.source,
                "hits": self.hits, "status": self.status}


def _default_fetcher(url: str, params: dict, timeout: float) -> dict | None:
    """Fetch JSON over HTTP. Returns None on any failure (fail-closed)."""
    import requests
    try:
        r = requests.get(url, params=params, timeout=timeout)
        if r is None or r.status_code != 200:
            return None
        return r.json()
    except Exception:
        return None


class ResearchEngine:
    """Researches a target's stack and the techniques worth trying on it."""

    def __init__(self, knowledge=None, skills=None, fetcher=None,
                 timeout: float = 6.0) -> None:
        self.knowledge = knowledge
        self.skills = skills
        self.fetcher = fetcher or _default_fetcher
        self.timeout = timeout
        self.notes: list[ResearchNote] = []
        self._lookups = 0

    # ------------------------------------------------------------- triggers

    def versioned_components(self, tech: list[str]) -> list[tuple[str, str]]:
        """Extract (product, version) pairs from the fingerprint."""
        out: list[tuple[str, str]] = []
        for item in tech or []:
            m = _VERSIONED.search(str(item))
            if m:
                out.append((m.group(1).strip(), m.group(2)))
        return out

    # -------------------------------------------------------------- lookups

    def cve_lookup(self, product: str, version: str = "",
                   trigger: str = "versioned-component") -> ResearchNote:
        """Look up known CVEs for a product(+version); cached; fail-closed."""
        query = f"{product} {version}".strip()
        note = ResearchNote(trigger=trigger, query=query, source="nvd")
        self.notes.append(note)
        if self._lookups >= MAX_LOOKUPS:
            note.status = "skipped-budget"
            return note

        cache_key = f"nvd:{query.lower()}"
        cached = None
        if self.knowledge is not None:
            try:
                cached = self.knowledge.research_cache_get(cache_key, CACHE_TTL_S)
            except Exception:
                cached = None
        if cached is not None:
            note.hits = cached.get("hits", [])
            note.status = "cached"
            return note

        self._lookups += 1
        data = self.fetcher(NVD_API, {"keywordSearch": query, "resultsPerPage": 5},
                            self.timeout)
        if data is None:
            note.status = "unavailable"  # offline / rate-limited — continue
            return note
        hits: list[dict] = []
        for v in (data.get("vulnerabilities") or [])[:5]:
            cve = v.get("cve") or {}
            desc = ""
            for d in cve.get("descriptions") or []:
                if d.get("lang") == "en":
                    desc = d.get("value", "")
                    break
            sev = ""
            metrics = cve.get("metrics") or {}
            for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                if metrics.get(key):
                    sev = metrics[key][0].get("cvssData", {}).get("baseSeverity", "")
                    break
            hits.append({"id": cve.get("id", ""), "severity": sev,
                         "description": desc[:300]})
        note.hits = hits
        note.status = "ok" if hits else "empty"
        if self.knowledge is not None:
            try:
                self.knowledge.research_cache_put(cache_key, {"hits": hits})
            except Exception:
                pass
        return note

    def recent_cves(self, tech: list[str], days: int = 7,
                    trigger: str = "cve-drop-watch") -> list[ResearchNote]:
        """CVEs *published in the last `days` days* for the fingerprinted stack.

        The watch daemon's trigger: a new CVE drops for a product the target
        runs — hunt it before the window closes. One bounded query per
        versioned product, fail-closed (offline => status 'unavailable').
        """
        from datetime import datetime, timedelta, timezone
        end = datetime.now(timezone.utc)
        start = end - timedelta(days=days)
        fmt = "%Y-%m-%dT%H:%M:%S.000"
        notes: list[ResearchNote] = []
        for product, _version in self.versioned_components(tech)[:MAX_LOOKUPS]:
            note = ResearchNote(trigger=trigger,
                                query=f"{product} (published last {days}d)",
                                source="nvd")
            self.notes.append(note)
            data = self.fetcher(NVD_API, {
                "keywordSearch": product,
                "pubStartDate": start.strftime(fmt),
                "pubEndDate": end.strftime(fmt),
                "resultsPerPage": 10,
            }, self.timeout)
            if data is None:
                note.status = "unavailable"
                notes.append(note)
                continue
            for v in (data.get("vulnerabilities") or [])[:10]:
                cve = v.get("cve") or {}
                desc = ""
                for d in cve.get("descriptions") or []:
                    if d.get("lang") == "en":
                        desc = d.get("value", "")
                        break
                if cve.get("id"):
                    note.hits.append({"id": cve["id"],
                                      "published": cve.get("published", ""),
                                      "description": desc[:300]})
            note.status = "ok" if note.hits else "empty"
            notes.append(note)
        return notes

    def local_research(self, query: str, trigger: str) -> ResearchNote:
        """Search the skill library + knowledge store — what zeroday already knows."""
        note = ResearchNote(trigger=trigger, query=query, source="skills+knowledge")
        self.notes.append(note)
        if self.skills is not None:
            try:
                for s in self.skills.search(query)[:3]:
                    note.hits.append({"skill": getattr(s, "name", str(s)),
                                      "relevance": round(getattr(s, "relevance_score", 0.0), 2)})
            except Exception:
                pass
        if self.knowledge is not None:
            try:
                for r in self.knowledge.recall_findings(query=query, limit=3):
                    note.hits.append({"prior_finding": r.get("title", ""),
                                      "technique": r.get("technique", "")})
            except Exception:
                pass
        note.status = "ok" if note.hits else "empty"
        return note

    # ----------------------------------------------------------- engagement

    def research_fingerprint(self, tech: list[str]) -> list[ResearchNote]:
        """Trigger 1: every versioned component in the fingerprint gets a CVE pass."""
        for product, version in self.versioned_components(tech)[:MAX_LOOKUPS]:
            self.cve_lookup(product, version)
        return self.notes

    def research_impact_versions(self, findings: list) -> list[ResearchNote]:
        """Trigger 2: versions exfiltrated by impact chains get a CVE pass."""
        seen = {n.query for n in self.notes}
        for f in findings or []:
            if "impact-proof" not in (getattr(f, "tags", None) or []):
                continue
            body = getattr(getattr(f, "evidence", None), "response_body", "") or ""
            m = re.search(r"(MariaDB|MySQL|PostgreSQL|SQLite|Microsoft SQL Server)"
                          r"[\s\-/]*(\d+(?:\.\d+){0,3})", body, re.I)
            if m:
                q = f"{m.group(1)} {m.group(2)}"
                if q.lower() not in seen:
                    seen.add(q.lower())
                    self.cve_lookup(m.group(1), m.group(2),
                                    trigger="impact-extracted")
        return self.notes

    def research_uncharted(self, findings: list) -> list[ResearchNote]:
        """Trigger 3: confirmed techniques with no local skill → local research."""
        if self.skills is None:
            return self.notes
        try:
            known = set(self.skills.names())
        except Exception:
            known = set()
        done: set[str] = set()
        for f in findings or []:
            if getattr(f, "confidence", "") != "confirmed":
                continue
            technique = (getattr(f, "category", "") or "").replace(" ", "-").lower()
            if not technique or technique in done:
                continue
            done.add(technique)
            if not any(technique.split("-")[0] in k for k in known):
                self.local_research(technique, trigger="technique-uncharted")
        return self.notes

    def research_when_empty(self, findings: list, info: dict) -> list[ResearchNote]:
        """Trigger 4: nothing confirmed — never assume safe, research deeper."""
        if any(getattr(f, "confidence", "") == "confirmed" for f in findings or []):
            return self.notes
        tech = " ".join(info.get("tech") or [])[:80] or "web application"
        self.local_research(f"attack techniques for {tech}", trigger="converged-empty")
        # And a version-less CVE pass over bare product names (a component
        # with no visible version still has a history worth checking).
        if not self.versioned_components(info.get("tech") or []):
            for item in (info.get("tech") or [])[:2]:
                product = str(item).split("/")[0].split()[0]
                if len(product) >= 3 and product.isalpha():
                    self.cve_lookup(product, "", trigger="converged-empty")
        return self.notes

    # ------------------------------------------------------------ hypotheses

    def derive_hypotheses(self) -> list[dict]:
        """Turn CVE hits into attack hypotheses for the decision engine."""
        from .attack import get_module
        hyps: list[dict] = []
        seen: set[str] = set()
        for note in self.notes:
            for hit in note.hits:
                desc = hit.get("description", "")
                if not desc:
                    continue
                for pattern, module, why in _CVE_CLASS_HINTS:
                    if module in seen or get_module(module) is None:
                        continue
                    if pattern.search(desc):
                        seen.add(module)
                        hyps.append({
                            "attack_class": module,
                            "confidence": "medium",
                            "rationale": (f"Research: {hit.get('id', 'CVE')} — {why} "
                                          f"({note.query})."),
                            "source": "research",
                        })
        return hyps

    def summary(self) -> dict:
        return {"notes": [n.as_dict() for n in self.notes],
                "lookups": self._lookups}
