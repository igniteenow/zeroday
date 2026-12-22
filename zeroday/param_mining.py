"""Hidden-parameter mining (arjun-style) + JS sourcemap mining.

Two discovery techniques that find attack surface a crawl never sees:

* **Parameter mining** — endpoints that take hidden query/body parameters no
  form or link exposes. Probes a curated wordlist of common parameter names
  and detects acceptance *differentially*: a reflected canary, a status-code
  change, or a significant length change that is STABLE across two different
  canary values (dynamic pages must not produce false hits).
* **Sourcemap mining** — ``<bundle>.js.map`` files ship the original
  unminified sources. Extracting API paths from those recovers routes the
  minified bundle's string table hides.
"""

from __future__ import annotations

import json
import re
import uuid
from typing import TYPE_CHECKING
from urllib.parse import urlencode, urljoin, urlsplit, urlunsplit

from .enumeration import extract_api_paths
from .http_client import HttpClient

if TYPE_CHECKING:
    import requests

# Curated hidden-parameter wordlist (high-yield names from public research
# and arjun's default list, trimmed to the most productive).
PARAM_WORDLIST: list[str] = [
    "id", "q", "search", "query", "keyword", "page", "limit", "offset",
    "sort", "order", "filter", "category", "cat", "type", "format",
    "callback", "next", "url", "redirect", "redirect_uri", "return", "returnUrl",
    "dest", "destination", "file", "path", "filename", "download", "include",
    "template", "view", "name", "user", "username", "email", "uid", "pid",
    "token", "key", "apikey", "api_key", "auth", "session", "lang", "locale",
    "debug", "test", "admin", "mode", "action", "cmd", "exec", "command",
    "data", "input", "text", "content", "body", "title", "message", "comment",
    "status", "state", "start", "end", "date", "from", "to", "ref", "source",
]

# Minimum response-length delta (bytes) that counts as "this param did
# something". Below this, a length change is almost certainly dynamic noise.
_MIN_LEN_DELTA = 60


def _with_param(url: str, param: str, value: str) -> str:
    parts = urlsplit(url)
    q = f"{parts.query}&" if parts.query else ""
    return urlunsplit(parts._replace(query=f"{q}{urlencode({param: value})}"))


def _meaningful(baseline_status: int, baseline_len: int,
                status: int, length: int) -> bool:
    if status != baseline_status:
        return True
    return abs(length - baseline_len) >= _MIN_LEN_DELTA


def mine_params(client: HttpClient, url: str, wordlist: list[str] | None = None,
                max_params: int = 40, chunk_size: int = 20) -> list[str]:
    """Discover hidden GET parameters on one endpoint (Arjun's method).

    1. Two baselines learn the page's stability (dynamic pages only accept
       reflection evidence).
    2. The wordlist is probed in CHUNKS — one request per ``chunk_size``
       names, each name set to a distinct canary. Quiet chunks are discarded;
       reflected canaries are instant hits; a chunk whose response differs
       meaningfully AND stably across two canary sets is bisected to single
       names.

    Result: ~5-10 requests instead of one per name. Returns accepted
    parameter names (may be empty). Never raises.
    """
    names = (wordlist or PARAM_WORDLIST)[:max_params]
    if not names:
        return []

    base1 = client.get(url)
    if base1 is None:
        return []
    base2 = client.get(url)
    if base2 is None:
        return []
    base_status = base1.status_code
    base_len = len(base1.text or "")
    dynamic = _meaningful(base1.status_code, base_len,
                          base2.status_code, len(base2.text or ""))

    found: set[str] = set()

    def probe(chunk: list[str]) -> tuple[dict, "requests.Response | None"]:
        canaries = {n: f"zd{uuid.uuid4().hex[:6]}" for n in chunk}
        u = url
        for n, c in canaries.items():
            u = _with_param(u, n, c)
        return canaries, client.get(u)

    def scan(chunk: list[str]) -> None:
        if not chunk:
            return
        canaries, r1 = probe(chunk)
        if r1 is None:
            return
        body1 = r1.text or ""
        reflected = [n for n, c in canaries.items() if c in body1]
        found.update(reflected)
        remaining = [n for n in chunk if n not in reflected]
        if not remaining or dynamic:
            return
        if not _meaningful(base_status, base_len, r1.status_code, len(body1)):
            return
        # Loud chunk — verify stability with a second, different canary set.
        canaries2, r2 = probe(remaining)
        if r2 is None:
            return
        body2 = r2.text or ""
        reflected2 = [n for n, c in canaries2.items() if c in body2]
        found.update(reflected2)
        remaining = [n for n in remaining if n not in reflected2]
        if not remaining:
            return
        stable = (
            r2.status_code == r1.status_code
            and abs(len(body2) - len(body1)) < _MIN_LEN_DELTA
            and _meaningful(base_status, base_len, r2.status_code, len(body2))
        )
        if not stable:
            return
        if len(remaining) == 1:
            found.add(remaining[0])
            return
        mid = len(remaining) // 2
        scan(remaining[:mid])
        scan(remaining[mid:])

    for i in range(0, len(names), chunk_size):
        scan(names[i:i + chunk_size])
    return sorted(found)


def discover_sourcemap_paths(client: HttpClient, base_url: str,
                             script_urls: list[str],
                             max_maps: int = 8) -> set[str]:
    """Fetch ``<script>.map`` sourcemaps and mine API paths from the sources.

    Sourcemaps carry the ORIGINAL unminified source (``sourcesContent``) —
    API route literals survive there even when the minified bundle strips
    them. Returns discovered API paths (may be empty). Never raises.
    """
    found: set[str] = set()
    fetched = 0
    for su in script_urls:
        if fetched >= max_maps:
            break
        map_url = su if su.endswith(".map") else su + ".map"
        r = client.get(map_url)
        if r is None or r.status_code != 200:
            continue
        fetched += 1
        try:
            doc = json.loads(r.text)
        except (ValueError, TypeError):
            continue
        contents = doc.get("sourcesContent") or []
        for src in contents:
            if isinstance(src, str):
                found |= extract_api_paths(src)
        # Even the sources list alone leaks route-shaped strings.
        for name in doc.get("sources") or []:
            if isinstance(name, str) and re.search(r"/(api|rest|graphql)/", name):
                found.add(urlsplit(name).path)
    return found
