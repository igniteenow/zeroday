"""Tests for memory precision: importance scoring, write-time dedupe,
ranked recall, and bounded retention (compaction)."""

from __future__ import annotations

import time

from zeroday.findings import Evidence, Finding
from zeroday.knowledge import KnowledgeStore, importance_of


def _finding(title, severity, endpoint, confidence="confirmed", technique_cat="sql-injection"):
    return Finding(
        title=title, severity=severity, category=technique_cat,
        endpoint=endpoint, description="d", remediation="r",
        evidence=Evidence(method="GET", url=endpoint, status=200),
        confidence=confidence, tags=[],
    )


def test_importance_scoring():
    assert importance_of("critical", "confirmed", True) == 30.0
    assert importance_of("critical", "confirmed", False) == 20.0
    assert importance_of("high", "suspected", False) == 6.0
    assert importance_of("info", "suspected", False) == 0.5


def test_dedupe_increments_hits_not_rows(tmp_path):
    k = KnowledgeStore(db_path=str(tmp_path / "k.db"))
    f = _finding("SQLi", "critical", "http://t/search?q=1")
    k.record_finding(f, technique="sql-injection", verified=True, target="http://t")
    k.record_finding(f, technique="sql-injection", verified=True, target="http://t")
    k.record_finding(f, technique="sql-injection", verified=True, target="http://t")
    rows = k.recall_findings(target="http://t")
    assert len(rows) == 1
    assert rows[0]["hits"] == 3
    assert rows[0]["importance"] == 30.0
    k.close()


def test_recall_ranks_by_importance_then_recency(tmp_path):
    k = KnowledgeStore(db_path=str(tmp_path / "k.db"))
    k.record_finding(_finding("low thing", "low", "http://t/a"),
                     technique="misc", target="http://t")
    k.record_finding(_finding("crit thing", "critical", "http://t/b"),
                     technique="sqli", verified=True, target="http://t")
    k.record_finding(_finding("med thing", "medium", "http://t/c", confidence="confirmed"),
                     technique="misc", target="http://t")
    rows = k.recall_findings(target="http://t")
    assert [r["title"] for r in rows] == ["crit thing", "med thing", "low thing"]
    k.close()


def test_compact_prunes_old_low_importance(tmp_path):
    k = KnowledgeStore(db_path=str(tmp_path / "k.db"))
    old = time.time() - 100 * 86400  # 100 days old
    k.record_finding(_finding("old noise", "low", "http://t/old", confidence="suspected"),
                     technique="misc", target="http://t")
    k._conn.execute("UPDATE findings SET created_at = ?", (old,))
    k.record_finding(_finding("old but proven", "low", "http://t/old2", confidence="suspected"),
                     technique="misc", verified=True, target="http://t")
    k._conn.execute("UPDATE findings SET created_at = ? WHERE title = 'old but proven'", (old,))
    k._conn.commit()
    result = k.compact(max_age_days=90)
    titles = [r["title"] for r in k.recall_findings(target="http://t")]
    assert result["pruned_by_age"] == 1
    assert "old noise" not in titles
    assert "old but proven" in titles  # verified memories never expire
    k.close()


def test_compact_caps_total(tmp_path):
    k = KnowledgeStore(db_path=str(tmp_path / "k.db"))
    for i in range(12):
        k.record_finding(
            _finding(f"finding-{i}", "low" if i < 8 else "high",
                     f"http://t/{i}", confidence="suspected"),
            technique="misc", target="http://t")
    result = k.compact(max_findings=10)
    rows = k.recall_findings(target="http://t", limit=100)
    assert len(rows) == 10
    assert result["pruned_by_cap"] == 2
    # The two dropped were the lowest-importance, oldest ones.
    assert all(r["severity"] == "high" for r in rows[:2])
    k.close()


def test_stats_reports_avg_importance(tmp_path):
    k = KnowledgeStore(db_path=str(tmp_path / "k.db"))
    k.record_finding(_finding("a", "critical", "http://t/a"),
                     technique="sqli", verified=True, target="http://t")
    s = k.stats()
    assert s["avg_importance"] == 30.0
    k.close()
