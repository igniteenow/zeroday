"""Durable knowledge store — zeroday's cross-run memory (the ARTEX dual-graph analog).

ARTEX's moat is that it keeps the agent's whole state in a queryable database
with **provenance** — every conclusion traceable to its source evidence. This
module gives zeroday the same capability, self-contained (stdlib ``sqlite3``,
no Postgres), persisted across runs at ``~/.zeroday/knowledge.db``.

Three tables mirror ARTEX's two graphs, compressed into one store:

* **assets** — the *asset graph*: host/domain/ip/service/endpoint nodes with
  first/last-seen timestamps. Dedup is done here by *program* (a primary key),
  never left to the LLM.
* **findings** — the *exploration graph's* conclusions: every finding with its
  technique, endpoint, PoC, evidence snippet, and a ``verified`` flag.
* **techniques** — a reusable library of attack techniques, each linked to the
  findings that exercised it (provenance edge: finding → technique → asset).

Because it survives across runs, a later engagement against the same domain can
**recall** prior assets and findings instead of starting cold — exactly the
cross-session memory Hermes/ARTEX advertise.
"""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from urllib.parse import urlsplit

SCHEMA = """
CREATE TABLE IF NOT EXISTS assets (
    id          TEXT PRIMARY KEY,        -- normalized host or endpoint
    kind        TEXT NOT NULL,           -- host | domain | ip | endpoint | service
    value       TEXT NOT NULL,
    first_seen  REAL NOT NULL,
    last_seen   REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS findings (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    title       TEXT NOT NULL,
    severity    TEXT NOT NULL,
    endpoint    TEXT NOT NULL,
    category    TEXT NOT NULL,
    technique   TEXT NOT NULL,
    confidence  TEXT NOT NULL,
    poc         TEXT,
    evidence    TEXT,
    verified    INTEGER NOT NULL DEFAULT 0,
    target      TEXT NOT NULL,
    created_at  REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS techniques (
    name        TEXT PRIMARY KEY,
    description TEXT,
    tags        TEXT,                     -- JSON list
    created_at  REAL NOT NULL,
    last_used   REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_findings_endpoint ON findings(endpoint);
CREATE INDEX IF NOT EXISTS idx_findings_technique ON findings(technique);
CREATE INDEX IF NOT EXISTS idx_findings_target ON findings(target);
"""


class KnowledgeStore:
    """A small, durable, queryable memory for assets, findings, and techniques."""

    def __init__(self, db_path: str | None = None) -> None:
        self.path = Path(db_path) if db_path else (Path.home() / ".zeroday" / "knowledge.db")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.path))
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(SCHEMA)
        self._conn.commit()

    # ------------------------------------------------------------------ write

    def record_asset(self, kind: str, value: str) -> None:
        """Insert-or-update an asset node (dedup by normalized id)."""
        key = f"{kind}:{value}"
        now = time.time()
        self._conn.execute(
            "INSERT INTO assets (id, kind, value, first_seen, last_seen) "
            "VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT(id) DO UPDATE SET last_seen = excluded.last_seen",
            (key, kind, value, now, now),
        )
        self._conn.commit()

    def record_finding(self, finding, technique: str = "unknown", verified: bool = False,
                       target: str = "") -> None:
        """Store one finding with provenance (technique + endpoint + evidence)."""
        ev = ""
        try:
            ev = json.dumps(finding.evidence.as_dict()) if getattr(finding, "evidence", None) else ""
        except Exception:
            ev = ""
        self._conn.execute(
            "INSERT INTO findings (title, severity, endpoint, category, technique, "
            "confidence, poc, evidence, verified, target, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                finding.title, finding.severity, finding.endpoint, finding.category,
                technique, finding.confidence, finding.poc, ev,
                int(verified), target, time.time(),
            ),
        )
        self._conn.commit()

    def record_technique(self, name: str, description: str = "", tags: list[str] | None = None) -> None:
        now = time.time()
        self._conn.execute(
            "INSERT INTO techniques (name, description, tags, created_at, last_used) "
            "VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT(name) DO UPDATE SET last_used = excluded.last_used, "
            "description = COALESCE(excluded.description, description)",
            (name, description, json.dumps(tags or []), now, now),
        )
        self._conn.commit()

    # ------------------------------------------------------------------- read

    def recall_findings(self, target: str | None = None, endpoint: str | None = None,
                        technique: str | None = None, query: str | None = None,
                        limit: int = 50) -> list[dict]:
        """Recall prior findings, optionally filtered — cross-run memory.

        ``query`` is a broad substring match across title, technique, category,
        and endpoint (the "what did I learn about X" recall).
        """
        q = "SELECT * FROM findings"
        where, params = [], []
        if target:
            where.append("target = ?")
            params.append(target)
        if endpoint:
            where.append("endpoint LIKE ?")
            params.append(f"%{endpoint}%")
        if technique:
            where.append("technique = ?")
            params.append(technique)
        if query:
            where.append("(title LIKE ? OR technique LIKE ? OR category LIKE ? OR endpoint LIKE ?)")
            like = f"%{query}%"
            params.extend([like, like, like, like])
        if where:
            q += " WHERE " + " AND ".join(where)
        q += " ORDER BY created_at DESC LIMIT ?"
        params.append(limit)
        return [dict(r) for r in self._conn.execute(q, params).fetchall()]

    def recall_assets(self, limit: int = 200) -> list[dict]:
        return [dict(r) for r in self._conn.execute(
            "SELECT * FROM assets ORDER BY last_seen DESC LIMIT ?", (limit,)).fetchall()]

    def techniques(self) -> list[dict]:
        return [dict(r) for r in self._conn.execute(
            "SELECT * FROM techniques ORDER BY last_used DESC").fetchall()]

    def stats(self) -> dict:
        n_assets = self._conn.execute("SELECT COUNT(*) FROM assets").fetchone()[0]
        n_findings = self._conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
        n_tech = self._conn.execute("SELECT COUNT(*) FROM techniques").fetchone()[0]
        verified = self._conn.execute(
            "SELECT COUNT(*) FROM findings WHERE verified = 1").fetchone()[0]
        return {"assets": n_assets, "findings": n_findings,
                "techniques": n_tech, "verified_findings": verified}

    def close(self) -> None:
        try:
            self._conn.commit()
            self._conn.close()
        except Exception:
            pass


def normalize_endpoint(url: str) -> str:
    """Reduce a URL to a stable endpoint key (scheme+host+path, no query)."""
    try:
        s = urlsplit(url)
        return f"{s.scheme}://{s.netloc}{s.path}"
    except ValueError:
        return url
