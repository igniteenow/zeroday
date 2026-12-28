"""Tests for the research engine: when-to-research triggers, CVE cache,
fail-closed offline behavior, and hypothesis derivation. No real network —
a fake fetcher replays canned NVD payloads.
"""

from __future__ import annotations

from zeroday.findings import Evidence, Finding
from zeroday.knowledge import KnowledgeStore
from zeroday.research import ResearchEngine


def _nvd_payload(cve_id="CVE-2021-41773", desc="Apache path traversal RCE"):
    return {"vulnerabilities": [{"cve": {
        "id": cve_id,
        "descriptions": [{"lang": "en", "value": desc}],
        "metrics": {"cvssMetricV31": [{"cvssData": {"baseSeverity": "CRITICAL"}}]},
    }}]}


class FakeFetcher:
    def __init__(self, payload=None):
        self.payload = payload
        self.calls: list[str] = []

    def __call__(self, url, params, timeout):
        self.calls.append(params.get("keywordSearch", ""))
        return self.payload


def _engine(tmp_path, payload=None):
    return ResearchEngine(knowledge=KnowledgeStore(db_path=str(tmp_path / "k.db")),
                          fetcher=FakeFetcher(payload))


def test_versioned_component_extraction():
    eng = ResearchEngine(fetcher=FakeFetcher(None))
    pairs = eng.versioned_components(["nginx 1.18.0", "Apache/2.4.49 (Ubuntu)",
                                      "just-a-name", "Python"])
    assert ("nginx", "1.18.0") in pairs
    assert ("Apache", "2.4.49") in pairs
    assert all(p[1][0].isdigit() for p in pairs)


def test_cve_lookup_records_trigger_and_hits(tmp_path):
    eng = _engine(tmp_path, _nvd_payload())
    note = eng.cve_lookup("apache", "2.4.49")
    assert note.status == "ok"
    assert note.trigger == "versioned-component"
    assert note.hits[0]["id"] == "CVE-2021-41773"
    assert note.hits[0]["severity"] == "CRITICAL"


def test_cve_lookup_cached_on_second_call(tmp_path):
    fetcher = FakeFetcher(_nvd_payload())
    eng = ResearchEngine(knowledge=KnowledgeStore(db_path=str(tmp_path / "k.db")),
                         fetcher=fetcher)
    eng.cve_lookup("apache", "2.4.49")
    eng._lookups = 0  # bypass budget for the test
    note = eng.cve_lookup("apache", "2.4.49")
    assert note.status == "cached"
    assert len(fetcher.calls) == 1  # network hit once


def test_offline_is_fail_closed_not_fatal(tmp_path):
    eng = _engine(tmp_path, payload=None)  # fetcher returns None
    note = eng.cve_lookup("nginx", "1.18.0")
    assert note.status == "unavailable"
    assert note.hits == []


def test_lookup_budget_is_bounded(tmp_path):
    eng = _engine(tmp_path, _nvd_payload())
    for i in range(10):
        eng.cve_lookup(f"product{i}", "1.0")
    statuses = [n.status for n in eng.notes]
    assert statuses.count("ok") <= 3
    assert "skipped-budget" in statuses


def test_converged_empty_triggers_deeper_research(tmp_path):
    eng = _engine(tmp_path, _nvd_payload())
    eng.research_when_empty([], {"tech": ["nginx"]})
    triggers = {n.trigger for n in eng.notes}
    assert "converged-empty" in triggers  # never assume safe


def test_confirmed_findings_suppress_empty_trigger(tmp_path):
    f = Finding(title="t", severity="high", category="x", endpoint="http://t",
                description="d", remediation="r",
                evidence=Evidence(method="GET", url="http://t"),
                confidence="confirmed")
    eng = _engine(tmp_path, _nvd_payload())
    eng.research_when_empty([f], {"tech": ["nginx"]})
    assert eng.notes == []


def test_impact_extracted_version_triggers_lookup(tmp_path):
    f = Finding(title="IMPACT", severity="critical", category="impact-proof",
                endpoint="http://t/search", description="d", remediation="r",
                evidence=Evidence(method="GET", url="http://t/search",
                                  response_body="version: MySQL 8.0.33-log"),
                tags=["impact-proof"])
    eng = _engine(tmp_path, _nvd_payload("CVE-2023-0001", "MySQL information disclosure"))
    eng.research_impact_versions([f])
    assert any(n.trigger == "impact-extracted" and "8.0.33" in n.query
               for n in eng.notes)


def test_cve_hits_derive_attack_hypotheses(tmp_path):
    eng = _engine(tmp_path, _nvd_payload(desc="SQL injection in the login handler"))
    eng.cve_lookup("wordpress", "6.0")
    hyps = eng.derive_hypotheses()
    assert any(h["attack_class"] == "sqli" and h["source"] == "research" for h in hyps)


def test_empty_research_derives_no_hypotheses(tmp_path):
    eng = _engine(tmp_path, _nvd_payload())
    assert eng.derive_hypotheses() == []
