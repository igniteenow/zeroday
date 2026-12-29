"""Web research — the agent's library when its own knowledge runs out.

A senior pentester who hits an unfamiliar stack doesn't guess: they research
the technique, then come back and fire. ``dorking.py`` needs external CLIs
(googler/ddgr/gh) that aren't installed everywhere; this module needs only
``requests`` — the dependency zeroday already has — so research works on any
OS the agent lands on.

* ``search(query)`` — DuckDuckGo's HTML endpoint, parsed to title/URL/snippet
  rows. No API key, no JS engine, no external binary.
* ``research_technique(query)`` — search plus a skim of the top results'
  text, compacted into notes the agent can act on.

Fail-closed like everything else: offline or blocked ⇒ empty results and a
recorded reason, never an exception into the agent loop.
"""

from __future__ import annotations

import re
from urllib.parse import quote_plus, unquote, urlparse, parse_qs

import requests

_SEARCH_URL = "https://html.duckduckgo.com/html/"
_UA = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                     "AppleWebKit/537.36 (KHTML, like Gecko) "
                     "Chrome/126.0.0.0 Safari/537.36"}
_TIMEOUT = 10.0
_MAX_RESULTS = 8
_SNIPPET_CHARS = 400

_RESULT_RE = re.compile(
    r'class="result__a"[^>]*href="([^"]+)"[^>]*>(.*?)</a>.*?'
    r'class="result__snippet"[^>]*>(.*?)</a>', re.S)
_TAG_RE = re.compile(r"<[^>]+>")


def _clean(html: str) -> str:
    return _TAG_RE.sub("", html).replace("&amp;", "&").replace("&#x27;", "'").strip()


def _unwrap_ddg(url: str) -> str:
    """DuckDuckGo wraps result URLs in a redirect; pull the real one out."""
    if "duckduckgo.com" in url:
        qs = parse_qs(urlparse(url).query)
        if "uddg" in qs:
            return unquote(qs["uddg"][0])
    return url


def search(query: str, max_results: int = _MAX_RESULTS) -> list[dict]:
    """Search the web; return [{title, url, snippet}]. Empty on any failure."""
    try:
        resp = requests.post(_SEARCH_URL, data={"q": query}, headers=_UA,
                             timeout=_TIMEOUT)
        if resp.status_code != 200:
            resp = requests.get(_SEARCH_URL, params={"q": query},
                                headers=_UA, timeout=_TIMEOUT)
        if resp.status_code != 200:
            return []
    except Exception:
        return []
    results = []
    for url, title, snippet in _RESULT_RE.findall(resp.text):
        results.append({
            "title": _clean(title),
            "url": _unwrap_ddg(url),
            "snippet": _clean(snippet)[:_SNIPPET_CHARS],
        })
        if len(results) >= max_results:
            break
    return results


def _skim(url: str) -> str:
    """Fetch a page and condense it to readable text (bounded)."""
    try:
        resp = requests.get(url, headers=_UA, timeout=_TIMEOUT)
        if resp.status_code != 200:
            return ""
    except Exception:
        return ""
    text = _TAG_RE.sub(" ", resp.text)
    text = re.sub(r"\s+", " ", text).strip()
    return text[:1500]


def research_technique(query: str, skim_top: int = 2) -> dict:
    """Search + skim the top hits. The agent's 'how do I exploit X' answer."""
    results = search(query)
    notes = []
    for r in results[:max(0, skim_top)]:
        body = _skim(r["url"])
        if body:
            notes.append({"url": r["url"], "title": r["title"], "notes": body})
    return {"query": query, "results": results, "notes": notes,
            "available": bool(results)}
