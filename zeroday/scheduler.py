"""zeroday's 24/7 scheduler — hunts on a clock, even when nobody is watching.

Jobs live in ~/.zeroday/jobs.json. Anything that can parse an interval can
add one; the TUI's scheduler thread (and `zeroday --every` headless mode)
fires them. Each run is a SUBPROCESS engagement — a crashed hunt can never
take the operator console down with it.

Interval syntax: "30m", "2h", "1d", or "every 2h" style phrases.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import time
from pathlib import Path

_INTERVAL_RE = re.compile(
    r"^(?:every\s+)?(\d+)\s*(s|sec|m|min|h|hr|hour|d|day)s?\b", re.IGNORECASE)
_UNIT_SECONDS = {"s": 1, "sec": 1, "m": 60, "min": 60, "h": 3600, "hr": 3600,
                 "hour": 3600, "d": 86400, "day": 86400}


def parse_interval(text: str) -> int | None:
    """'every 2h' -> 7200 (seconds). None when unparseable."""
    m = _INTERVAL_RE.match(text.strip())
    if not m:
        return None
    return int(m.group(1)) * _UNIT_SECONDS[m.group(2).lower()]


def jobs_path() -> Path:
    p = Path.home() / ".zeroday"
    p.mkdir(parents=True, exist_ok=True)
    return p / "jobs.json"


def load_jobs(path: Path | None = None) -> list[dict]:
    p = path or jobs_path()
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except Exception:
        return []


def save_jobs(jobs: list[dict], path: Path | None = None) -> None:
    p = path or jobs_path()
    p.write_text(json.dumps(jobs, indent=2), encoding="utf-8")


def add_job(target: str, every: str, path: Path | None = None) -> dict | None:
    secs = parse_interval(every)
    if secs is None:
        return None
    jobs = load_jobs(path)
    job = {"target": target, "every_seconds": secs, "added": time.time(),
           "last_run": 0.0, "last_status": "never"}
    jobs.append(job)
    save_jobs(jobs, path)
    return job


def due_jobs(jobs: list[dict], now: float | None = None) -> list[dict]:
    now = time.time() if now is None else now
    return [j for j in jobs
            if now - float(j.get("last_run", 0)) >= float(j.get("every_seconds", 0))]


def run_job(job: dict, out_dir: str = "./reports/scheduled") -> str:
    """Fire one engagement as a subprocess. Returns a one-line outcome."""
    Path(out_dir).mkdir(parents=True, exist_ok=True)
    try:
        p = subprocess.run(
            [sys.executable, "-m", "zeroday.cli", job["target"], "--out", out_dir],
            capture_output=True, text=True, timeout=3600)
        ok = p.returncode == 0
        m = re.search(r"findings\s+(\d+)", p.stdout or "")
        n = m.group(1) if m else "?"
        return f"{'done' if ok else 'failed'} · {n} findings"
    except subprocess.TimeoutExpired:
        return "timed out"
    except Exception as e:
        return f"error: {type(e).__name__}"


class Scheduler:
    """Minimal ticker: check due jobs on an interval, run them serially."""

    def __init__(self, path: Path | None = None, tick_seconds: float = 30.0,
                 on_event=None):
        self.path = path
        self.tick = tick_seconds
        self.on_event = on_event  # callback(str) for UI notices
        self._stop = threading_event()

    @staticmethod
    def _now() -> float:
        return time.time()

    def tick_once(self) -> list[str]:
        events = []
        jobs = load_jobs(self.path)
        for job in due_jobs(jobs):
            events.append(f"hunt fired: {job['target']}")
            outcome = run_job(job)
            job["last_run"] = self._now()
            job["last_status"] = outcome
            events.append(f"hunt {outcome} ({job['target']})")
        save_jobs(jobs, self.path)
        return events

    def serve_forever(self) -> None:  # pragma: no cover - loop
        while not self._stop.is_set():
            for ev in self.tick_once():
                if self.on_event:
                    self.on_event(ev)
            self._stop.wait(self.tick)

    def stop(self) -> None:
        self._stop.set()


def threading_event():
    import threading
    return threading.Event()
