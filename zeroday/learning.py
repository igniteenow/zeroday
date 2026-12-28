"""Learning engine — zeroday gets measurably better with every engagement.

A senior hacker walks into a new engagement carrying every lesson from the
last hundred: "Angular SPA + nginx? The API is the surface, JWTs are usually
weak, and time-based blind SQLi hides in search filters." This module gives
zeroday that memory with data instead of folklore:

1. **Record** — after each engagement, every module's outcome (attempts,
   confirmed, suspected, stalled) is written to the knowledge store keyed by
   a *stack signature* (the normalized tech fingerprint), plus a global
   ``generic`` bucket so learning transfers to never-seen stacks.
2. **Advise** — before planning, ``module_weights`` turns that history into
   per-module multipliers the decision engine applies to priorities. Modules
   that repeatedly confirm findings on this stack run earlier; modules that
   repeatedly produce nothing drift later in the order.
3. **Never skip** — weights are bounded (``FLOOR``..``BOOST_CAP``) and the
   decision engine's coverage sweep still runs every registered module.
   Learning reorders the hunt; it never amputates it. "We never find XSS on
   this stack" must never become "we didn't test XSS".

The engine is deterministic, dependency-free, and never raises — a corrupt
or empty history must degrade to the same behavior as no history.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

# Bounded influence: history may reorder the plan, never veto a module.
BOOST_CAP = 1.6
FLOOR = 0.55
# Don't trust a signal until a module has this many recorded engagements —
# one lucky (or unlucky) run is anecdote, two-plus starts to be evidence.
MIN_ENGAGEMENTS = 2
GENERIC_SIG = "generic"

_TOKEN_SPLIT = re.compile(r"[^a-z0-9.]+")
_VERSION_TRAIL = re.compile(r"\d+(\.\d+)+$")


def stack_signature(info: dict | None, target: str = "") -> str:
    """Reduce a target's fingerprint to a stable, generalizable stack key.

    Versions are deliberately stripped — "nginx" is the lesson, not
    "nginx 1.18.0" — so outcomes transfer across patch levels. Tokens come
    from the tech + WAF fingerprint, lowercased, split, de-versioned,
    deduplicated, and sorted. An empty fingerprint is ``generic``; an IP or
    localhost target adds nothing (the fingerprint is all we key on).
    """
    tokens: set[str] = set()
    for item in (info or {}).get("tech") or []:
        for tok in _TOKEN_SPLIT.split(str(item).lower()):
            tok = tok.strip(".")
            if not tok or tok.isdigit() or _VERSION_TRAIL.match(tok):
                continue
            tokens.add(tok)
    for item in (info or {}).get("waf") or []:
        for tok in _TOKEN_SPLIT.split(str(item).lower()):
            tok = tok.strip(".")
            if tok and not tok.isdigit() and not _VERSION_TRAIL.match(tok):
                tokens.add(tok)
    # Coarse platform hint from the URL itself (api./admin./dev. subdomains
    # behave differently and are cheap to learn from).
    host = (urlsplit(target).hostname or "") if target else ""
    for label in host.split("."):
        if label in ("api", "admin", "dev", "staging", "test", "internal"):
            tokens.add(label)
    return ",".join(sorted(tokens)) if tokens else GENERIC_SIG


class LearningEngine:
    """Turns recorded outcomes into planning advice, and engagements into outcomes."""

    def __init__(self, knowledge) -> None:
        self.knowledge = knowledge

    # ------------------------------------------------------------------ write

    def record_engagement(self, stack_sig: str, module_ledger: dict,
                          findings: list, target: str = "") -> int:
        """Persist every module's outcome for this engagement. Returns rows written.

        Each module that ran leaves one row under the specific stack signature
        AND one under ``generic`` — the specific row teaches "this stack", the
        generic row teaches "stacks like this in general" when the specific
        history is still too thin to trust.
        """
        confirmed_by_module: dict[str, int] = {}
        suspected_by_module: dict[str, int] = {}
        for f in findings or []:
            # Findings are attributed to the module that produced them via the
            # ``module`` tag when present (attack modules tag their findings).
            names = [t[7:] for t in (getattr(f, "tags", None) or [])
                     if t.startswith("module:")]
            for name in names or []:
                if getattr(f, "confidence", "") == "confirmed":
                    confirmed_by_module[name] = confirmed_by_module.get(name, 0) + 1
                else:
                    suspected_by_module[name] = suspected_by_module.get(name, 0) + 1

        rows = 0
        for module, rec in (module_ledger or {}).items():
            confirmed = confirmed_by_module.get(module, 0)
            suspected = suspected_by_module.get(module, 0)
            stalled = 1 if rec.get("error") and not rec.get("findings") else 0
            attempts = int(rec.get("attempts") or rec.get("runs") or 0)
            for sig in {stack_sig or GENERIC_SIG, GENERIC_SIG}:
                try:
                    self.knowledge.record_outcome(
                        sig, module, target, attempts=attempts,
                        confirmed=confirmed, suspected=suspected, stalled=stalled)
                    rows += 1
                except Exception:
                    pass
        return rows

    # ------------------------------------------------------------------ read

    def module_weights(self, stack_sig: str) -> dict[str, float]:
        """Per-module priority multipliers learned from history.

        Weight = FLOOR + (BOOST_CAP - FLOOR) * hit_rate, where hit_rate is
        the share of engagements on this stack where the module confirmed at
        least one finding. Cold start (no or thin history) returns 1.0 for
        everything — learning must be earned, not assumed.
        """
        stack_rows = self._rates(stack_sig)
        if stack_sig != GENERIC_SIG:
            total_eng = sum(r["engagements"] for r in stack_rows)
            if total_eng < MIN_ENGAGEMENTS:
                stack_rows = self._rates(GENERIC_SIG)
        weights: dict[str, float] = {}
        for r in stack_rows:
            if r["engagements"] < MIN_ENGAGEMENTS:
                continue
            # hit_rate: fraction of engagements with >=1 confirmed finding
            # (`confirmed` counts findings, so clamp against engagements).
            hit_rate = min(1.0, float(r["confirmed"] or 0) / max(1, r["engagements"]))
            weights[r["module"]] = round(FLOOR + (BOOST_CAP - FLOOR) * hit_rate, 3)
        return weights

    def _rates(self, stack_sig: str) -> list[dict]:
        try:
            return self.knowledge.outcome_rates(stack_sig)
        except Exception:
            return []

    def recall_wins(self, limit: int = 5, query: str | None = None) -> list[dict]:
        """Past verified/confirmed findings worth remembering before an attack.

        This is the 'what worked before' recall: the highest-importance
        confirmed memories surface first so the agent starts warm.
        """
        try:
            rows = self.knowledge.recall_findings(query=query, limit=limit * 3)
        except Exception:
            return []
        wins = [r for r in rows if r.get("verified") or r.get("confidence") == "confirmed"]
        return wins[:limit]

    def stats(self, stack_sig: str = GENERIC_SIG) -> dict:
        """Learning summary for the report: how much history, how decisive."""
        rows = self._rates(stack_sig)
        generic = self._rates(GENERIC_SIG) if stack_sig != GENERIC_SIG else rows
        # Every engagement records one row per module, so the engagement count
        # for a stack is the MAX per-module count, not the sum (which would be
        # module-engagements and inflate the number ~46x).
        return {
            "stack_sig": stack_sig,
            "engagements_on_stack": max((r["engagements"] for r in rows), default=0),
            "engagements_total": max((r["engagements"] for r in generic), default=0),
            "modules_with_history": len(rows),
            "weights": self.module_weights(stack_sig),
        }
