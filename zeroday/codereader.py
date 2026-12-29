"""Exhaustive source reading — every line, no grab-and-run.

A scanner greps. A 30-year pentester *reads* — every file, first line to
last, because the bug is always in the part a skimmer skipped. This module
gives the agent loop a disciplined way to do that against a source tree:

* ``list_source_files(root)`` — the full inventory (code files, size-ordered
  so nothing hides), so the agent works a checklist instead of wandering.
* ``read_lines(path, start, count)`` — numbered lines plus a progress ledger:
  ``lines_read / total (pct)`` and the next offset. The loop continues until
  coverage is 100%; a file is "read" only when every line has been returned.
* ``Coverage`` — per-tree tracker so the agent can prove (to itself and in
  the report) that nothing was skipped.

Caps guard the LLM context, never the coverage: long files are paged, not
truncated-and-forgotten. Binary/oversized files are listed as unreadable
with their size, so they are accounted for, not silently dropped.
"""

from __future__ import annotations

import os
from pathlib import Path

# Extensions treated as readable source. Anything else is listed as binary.
_SOURCE_EXTS = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".php", ".rb",
    ".java", ".go", ".cs", ".c", ".h", ".cpp", ".hpp", ".rs", ".kt",
    ".swift", ".pl", ".pm", ".sh", ".bash", ".ps1", ".sql", ".html",
    ".htm", ".xml", ".jsp", ".asp", ".aspx", ".vue", ".svelte", ".lua",
    ".yaml", ".yml", ".json", ".toml", ".ini", ".cfg", ".conf", ".env",
    ".md", ".txt", ".dockerfile", "",
}

# Directories never worth reading line-by-line (dependencies, build output).
_SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__",
              "dist", "build", ".next", "target", "vendor", ".idea"}

# One page of reading. Sized so a page fits an LLM tool result comfortably.
PAGE_LINES = 400


def list_source_files(root: str) -> list[dict]:
    """Every readable file under root, largest last (small files first — the
    agent builds context as it goes). Binary files are listed too, marked."""
    out: list[dict] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
        for name in filenames:
            p = Path(dirpath) / name
            try:
                size = p.stat().st_size
            except OSError:
                continue
            rel = str(p.relative_to(root)) if str(p).startswith(str(root)) else str(p)
            ext = p.suffix.lower()
            out.append({
                "path": str(p),
                "rel": rel.replace("\\", "/"),
                "size": size,
                "binary": ext not in _SOURCE_EXTS,
            })
    out.sort(key=lambda f: (f["binary"], f["size"]))
    return out


def count_lines(path: str) -> int | None:
    """Total line count, or None when the file isn't readable text."""
    try:
        with open(path, "rb") as fh:
            data = fh.read()
        if b"\x00" in data[:8192]:
            return None
        return data.count(b"\n") + (1 if data and not data.endswith(b"\n") else 0)
    except OSError:
        return None


def read_lines(path: str, start: int = 1, count: int = PAGE_LINES) -> dict:
    """One page of numbered lines plus the coverage ledger for this file.

    Returns {path, start, lines: ["12| code", ...], lines_returned, total,
    pct_read, next_start, complete}. ``complete`` is True only when the page
    reached EOF — the agent keeps paging until it is.
    """
    total = count_lines(path)
    if total is None:
        return {"path": path, "error": "unreadable (binary or missing)",
                "complete": True, "total": 0, "pct_read": 0}
    start = max(1, int(start))
    count = max(1, min(int(count), PAGE_LINES * 4))
    lines: list[str] = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for i, line in enumerate(fh, 1):
                if i < start:
                    continue
                if len(lines) >= count:
                    break
                lines.append(f"{i}| {line.rstrip()}")
    except OSError as exc:
        return {"path": path, "error": str(exc), "complete": True,
                "total": total, "pct_read": 0}
    end = start + len(lines) - 1
    return {
        "path": path,
        "start": start,
        "lines": lines,
        "lines_returned": len(lines),
        "total": total,
        "pct_read": round(100.0 * end / max(1, total), 1),
        "next_start": end + 1,
        "complete": end >= total,
    }


class Coverage:
    """Per-tree read ledger: which files are fully read, which are not."""

    def __init__(self, root: str) -> None:
        self.root = root
        self._done: dict[str, int] = {}  # path -> highest line read

    def record(self, path: str, through_line: int) -> None:
        self._done[path] = max(self._done.get(path, 0), through_line)

    def status(self) -> dict:
        files = [f for f in list_source_files(self.root) if not f["binary"]]
        rows = []
        read = 0
        for f in files:
            total = count_lines(f["path"]) or 0
            got = self._done.get(f["path"], 0)
            full = total > 0 and got >= total
            read += full
            rows.append({"rel": f["rel"], "total": total, "read_to": got,
                         "complete": full})
        return {
            "root": self.root,
            "files": len(files),
            "fully_read": read,
            "pct_files_read": round(100.0 * read / max(1, len(files)), 1),
            "unread": [r["rel"] for r in rows if not r["complete"]],
        }
