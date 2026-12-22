"""Tests for hidden-parameter mining and sourcemap mining.

No network — a FakeClient maps URLs to canned responses, including the
baseline/second-canary flows mine_params depends on.
"""

from __future__ import annotations

from dataclasses import dataclass

from zeroday.param_mining import discover_sourcemap_paths, mine_params


@dataclass
class FakeResp:
    status_code: int
    text: str
    headers: dict


class FakeClient:
    """Substring-keyed canned responses. Records requests."""

    base_url = "http://t"

    def __init__(self, mapping, default=(200, "stable page body")):
        self.mapping = mapping
        self.default = default
        self.requests: list[str] = []

    def get(self, url, **kw):
        self.requests.append(url)
        for key, (status, text) in self.mapping.items():
            if key in url:
                return FakeResp(status, text, {})
        status, text = self.default
        return FakeResp(status, text, {})


def test_reflected_canary_is_detected():
    # /search reflects whatever 'q' value it receives back into the page.
    class EchoClient(FakeClient):
        def get(self, url, **kw):
            self.requests.append(url)
            from urllib.parse import parse_qs, urlsplit
            q = parse_qs(urlsplit(url).query)
            val = q.get("q", [""])[0]
            if val:
                return FakeResp(200, f"you searched for {val}", {})
            return FakeResp(200, "stable page body", {})

    found = mine_params(EchoClient({}), "http://t/search", wordlist=["q", "nope"])
    assert found == ["q"]


def test_status_change_stable_across_two_canaries():
    # The endpoint 500s whenever 'id' is present, regardless of value.
    client = FakeClient({"id=": (500, "error")})
    found = mine_params(client, "http://t/item", wordlist=["id"])
    assert found == ["id"]


def test_dynamic_page_requires_reflection():
    # Baselines disagree (dynamic page): length/status deltas must NOT count.
    calls = {"n": 0}

    class DynClient(FakeClient):
        def get(self, url, **kw):
            self.requests.append(url)
            calls["n"] += 1
            # Every request returns a different-length page (dynamic).
            return FakeResp(200, "x" * (100 + calls["n"]), {})

    found = mine_params(DynClient({}), "http://t/dyn", wordlist=["q", "id"])
    assert found == []


def test_boring_endpoint_finds_nothing():
    client = FakeClient({})
    assert mine_params(client, "http://t/static", wordlist=["q", "id"]) == []


def test_chunked_bisection_finds_buried_param_cheaply():
    # One param buried in a 20-name wordlist causes a stable 500; the chunker
    # must bisect to it in far fewer requests than one-per-name (2 + 2×20).
    names = [f"p{i}" for i in range(19)] + ["debug"]

    class BuriedClient(FakeClient):
        def get(self, url, **kw):
            self.requests.append(url)
            if "debug=" in url:
                return FakeResp(500, "internal error", {})
            return FakeResp(200, "stable page body", {})

    client = BuriedClient({})
    found = mine_params(client, "http://t/x", wordlist=names, chunk_size=20)
    assert found == ["debug"]
    # One-per-name would cost up to 2 baselines + 2 probes × 20 names = 42.
    # Chunked: baselines + 1 loud chunk + stability + ~5 bisect levels with
    # quiet siblings — comfortably under half.
    assert len(client.requests) <= 20, len(client.requests)


def test_sourcemap_paths_mined_from_sources_content():
    doc = (
        '{"version":3,'
        '"sources":["webpack:///src/api/client.ts"],'
        '"sourcesContent":["fetch(`/rest/user/login`); fetch(`/api/v2/orders`)"]}'
    )
    client = FakeClient({"app.js.map": (200, doc)})
    found = discover_sourcemap_paths(client, "http://t", ["http://t/app.js"])
    assert "/rest/user/login" in found
    assert "/api/v2/orders" in found
    # The .map URL was actually probed.
    assert any(u.endswith("app.js.map") for u in client.requests)


def test_sourcemap_missing_is_silent():
    client = FakeClient({}, default=(404, "nope"))
    assert discover_sourcemap_paths(client, "http://t", ["http://t/app.js"]) == set()


def test_sourcemap_garbage_json_is_silent():
    client = FakeClient({"app.js.map": (200, "not json at all")})
    assert discover_sourcemap_paths(client, "http://t", ["http://t/app.js"]) == set()
