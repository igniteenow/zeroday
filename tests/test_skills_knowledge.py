"""Tests for the self-improvement layer: skills, knowledge store, and verification.

No live network: the skill draft path is exercised with a mocked LLM and the
deterministic fallback; the knowledge store is an in-memory/temp SQLite file;
the reproduce-before-report logic is tested on pure functions.
"""

from __future__ import annotations

import json
from unittest import mock

from zeroday import skills as sk
from zeroday.agent import _reproduced, _signature
from zeroday.findings import Evidence, Finding
from zeroday.knowledge import KnowledgeStore, normalize_endpoint
from zeroday.skills import Skill, SkillLibrary, draft_skill_from_finding


# --------------------------------------------------------------------------- #
# Skill library
# --------------------------------------------------------------------------- #

def test_bundled_seed_skills_load():
    lib = SkillLibrary(skills_dirs=[], state_dir=None)
    names = set(lib.names())
    # The four bundled seed skills must always be present.
    assert {"jwt-attacks", "idor-hunting", "blind-sqli-fingerprint-first",
            "api-endpoint-discovery"} <= names


def test_search_ranks_by_relevance():
    lib = SkillLibrary(skills_dirs=[], state_dir=None)
    hits = lib.search("forge a JWT with alg none")
    assert hits and hits[0].name == "jwt-attacks"


def test_save_and_reload_roundtrip(tmp_path):
    lib = SkillLibrary(skills_dirs=[str(tmp_path)], state_dir=str(tmp_path))
    s = Skill(name="my-technique", description="Do the thing.", body="# Procedure\n\n1. Step one.",
              tags=["test"], created_by="agent")
    path = lib.save(s)
    assert path.endswith("my-technique.md")
    # A fresh library over the same dir sees it.
    lib2 = SkillLibrary(skills_dirs=[str(tmp_path)], state_dir=str(tmp_path))
    assert "my-technique" in lib2.names()
    assert lib2.get("my-technique").created_by == "agent"


def test_record_use_and_stale(tmp_path):
    lib = SkillLibrary(skills_dirs=[str(tmp_path)], state_dir=str(tmp_path))
    lib.record_use("jwt-attacks")
    u = json.loads((tmp_path / "skill_usage.json").read_text())
    assert u["jwt-attacks"]["use_count"] == 1
    assert u["jwt-attacks"]["state"] == "active"
    # Nothing is stale right after use.
    assert "jwt-attacks" not in lib.stale(days=60)


# --------------------------------------------------------------------------- #
# Skill drafting
# --------------------------------------------------------------------------- #

def _finding(**kw) -> Finding:
    return Finding(
        title=kw.get("title", "XSS"),
        severity=kw.get("severity", "high"),
        category=kw.get("category", "xss"),
        endpoint=kw.get("endpoint", "http://x/"),
        description=kw.get("description", "desc"),
        remediation=kw.get("remediation", "fix"),
        evidence=Evidence(method="GET", url="http://x/", status=200, response_body="<svg>"),
    )


def test_draft_skill_deterministic_fallback():
    s = draft_skill_from_finding(
        None, "SQL injection (error-based)", "critical", "http://x/search",
        "desc", "use parameterized queries", "curl x", tags=["sqli"],
    )
    assert s is not None
    assert s.created_by == "agent"
    assert "SQL injection" in s.body
    assert "curl x" in s.body


def test_draft_skill_uses_llm_when_available():
    llm = mock.Mock()
    llm.enabled = True
    llm.complete.return_value = json.dumps({
        "name": "jwt-alg-confusion", "description": "Forge RS256 as HS256.",
        "category": "authentication", "tags": ["jwt"], "body": "## Procedure\n\n1. Recover key.",
    })
    s = draft_skill_from_finding(llm, "JWT alg confusion", "high", "http://x/",
                                 "d", "r", "poc", tags=[])
    assert s is not None
    assert s.name == "jwt-alg-confusion"
    assert s.created_by == "agent"
    assert s.body.startswith("## Procedure")


# --------------------------------------------------------------------------- #
# Knowledge store
# --------------------------------------------------------------------------- #

def test_knowledge_store_records_and_recalls(tmp_path):
    k = KnowledgeStore(db_path=str(tmp_path / "knowledge.db"))
    k.record_asset("host", "example.com")
    k.record_technique("sqli", "error-based", ["injection"])
    f = _finding(title="SQLi", category="injection", endpoint="http://example.com/search")
    k.record_finding(f, technique="sqli", verified=True, target="http://example.com")
    stats = k.stats()
    assert stats["assets"] == 1
    assert stats["findings"] == 1
    rows = k.recall_findings(target="http://example.com")
    assert rows and rows[0]["technique"] == "sqli"
    assert rows[0]["verified"] == 1
    k.close()


def test_knowledge_store_is_cross_run(tmp_path):
    db = str(tmp_path / "knowledge.db")
    k1 = KnowledgeStore(db_path=db)
    k1.record_finding(_finding(), technique="xss", verified=True, target="http://a")
    k1.close()
    # Reopen: the data persists.
    k2 = KnowledgeStore(db_path=db)
    assert k2.stats()["findings"] == 1
    k2.close()


def test_normalize_endpoint_drops_query():
    assert normalize_endpoint("http://x/a?q=1") == "http://x/a"
    assert normalize_endpoint("https://x:8080/b") == "https://x:8080/b"


# --------------------------------------------------------------------------- #
# Verification (reproduce-before-report)
# --------------------------------------------------------------------------- #

def test_signature_prefers_longest_alnum_run():
    assert _signature("error: SQLITE_ERROR near") == "SQLITE_ERROR"


def test_reproduced_exact_status_or_signature():
    ev = Evidence(method="GET", url="http://x/", status=500, response_body="SQLITE_ERROR near")
    assert _reproduced(ev, 500, "different body") is True          # exact status
    assert _reproduced(ev, 200, "still SQLITE_ERROR here") is True  # signature present
    assert _reproduced(ev, 200, "unrelated") is False               # neither
    assert _reproduced(ev, None, "x") is False


def test_reproduced_no_leniency_on_status_class():
    ev = Evidence(method="GET", url="http://x/", status=404, response_body="")
    # A 200 (same 2xx? no — 404 is 4xx) — a generic 200 must NOT reproduce a 404 finding.
    assert _reproduced(ev, 200, "app shell") is False
