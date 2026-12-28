"""Tests for the learning engine: outcomes recorded, weights earned, never a veto.

No network — a temp SQLite knowledge store per test.
"""

from __future__ import annotations

from zeroday.findings import Evidence, Finding
from zeroday.knowledge import KnowledgeStore
from zeroday.learning import (BOOST_CAP, FLOOR, GENERIC_SIG, LearningEngine,
                              stack_signature)


def _store(tmp_path):
    return KnowledgeStore(db_path=str(tmp_path / "k.db"))


def _finding(confirmed=True, module="sqli"):
    return Finding(
        title="t", severity="high", category="sql-injection",
        endpoint="http://t/search", description="d", remediation="r",
        evidence=Evidence(method="GET", url="http://t/search"),
        confidence="confirmed" if confirmed else "suspected",
        tags=[f"module:{module}"],
    )


def test_stack_signature_strips_versions_and_sorts():
    sig = stack_signature({"tech": ["nginx 1.18.0", "Express/4.18.2", "Ubuntu"]}, "")
    assert "1.18.0" not in sig and "4.18.2" not in sig
    assert sig.split(",") == sorted(sig.split(","))
    assert "nginx" in sig and "express" in sig


def test_stack_signature_empty_is_generic():
    assert stack_signature({}, "") == GENERIC_SIG
    assert stack_signature({"tech": []}, "http://127.0.0.1:5001") == GENERIC_SIG


def test_cold_start_gives_neutral_weights(tmp_path):
    eng = LearningEngine(_store(tmp_path))
    assert eng.module_weights("nginx") == {}


def test_learning_requires_min_engagements(tmp_path):
    eng = LearningEngine(_store(tmp_path))
    # A single engagement is anecdote — no weights yet.
    eng.record_engagement("nginx", {"sqli": {"runs": 1, "findings": 1}},
                          [_finding()], target="http://t")
    assert eng.module_weights("nginx") == {}


def test_repeated_success_boosts_module(tmp_path):
    eng = LearningEngine(_store(tmp_path))
    for _ in range(3):
        eng.record_engagement("nginx", {"sqli": {"runs": 1, "findings": 1}},
                              [_finding()], target="http://t")
    w = eng.module_weights("nginx")
    assert w["sqli"] == BOOST_CAP  # 100% hit rate -> full boost


def test_repeated_failure_demotes_but_never_vetoes(tmp_path):
    eng = LearningEngine(_store(tmp_path))
    for _ in range(4):
        eng.record_engagement("nginx", {"xxe": {"runs": 1, "findings": 0}},
                              [], target="http://t")
    w = eng.module_weights("nginx")
    assert w["xxe"] == FLOOR  # 0% hit rate -> floor, never 0 (never skipped)


def test_generic_bucket_teaches_unseen_stacks(tmp_path):
    eng = LearningEngine(_store(tmp_path))
    # Learn on one stack, ask about a different one: generic transfers.
    for _ in range(3):
        eng.record_engagement("apache", {"idor": {"runs": 1, "findings": 1}},
                              [_finding(module="idor")], target="http://t")
    w = eng.module_weights("totally-new-stack")
    assert w.get("idor") == BOOST_CAP


def test_recall_wins_prefers_confirmed(tmp_path):
    store = _store(tmp_path)
    eng = LearningEngine(store)
    eng.record_engagement(GENERIC_SIG, {"sqli": {"runs": 1, "findings": 2}},
                          [_finding(True), _finding(False)], target="http://t")
    # record_engagement doesn't write findings; recall reads the findings table.
    store.record_finding(_finding(True), technique="sql-injection",
                         verified=True, target="http://t")
    store.record_finding(_finding(False), technique="sql-injection",
                         verified=False, target="http://t")
    wins = eng.recall_wins(limit=5)
    assert wins and all(w["verified"] or w["confidence"] == "confirmed" for w in wins)


def test_stats_shape(tmp_path):
    eng = LearningEngine(_store(tmp_path))
    eng.record_engagement("nginx", {"sqli": {"runs": 1, "findings": 0}}, [], "http://t")
    s = eng.stats("nginx")
    assert s["stack_sig"] == "nginx"
    assert s["engagements_on_stack"] == 1
    assert s["engagements_total"] >= 1
