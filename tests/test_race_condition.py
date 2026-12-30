"""Live proof: the race-condition burst catches a genuine TOCTOU double-spend
on a deliberately non-atomic server (check-then-set with a sleep window)."""

import threading
import time
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qs, urlparse

import pytest
import requests
from http.server import ThreadingHTTPServer


class _RacyHandler(BaseHTTPRequestHandler):
    redeemed = False
    wins = 0
    lock = threading.Lock()

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path != "/redeem":
            self.send_response(404)
            self.end_headers()
            return
        # THE BUG: check-then-set with a sleep — the classic TOCTOU window.
        if not _RacyHandler.redeemed:
            time.sleep(0.05)  # widen the race window
            _RacyHandler.redeemed = True
            with _RacyHandler.lock:
                _RacyHandler.wins += 1
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"status": "success", "redeemed": true}')
        else:
            self.send_response(409)
            self.end_headers()
            self.wfile.write(b'{"status": "already redeemed"}')

    def log_message(self, *a):
        pass


class _ShimResponse:
    def __init__(self, r):
        self.status_code = r.status_code
        self.text = r.text
        self.headers = dict(r.headers)


class _ShimClient:
    """Minimal ctx.client surface for _burst: get/post + rate_limit."""

    rate_limit = 0.0

    def __init__(self, base):
        self.base = base
        self.s = requests.Session()
        self.s.trust_env = False

    def get(self, url, **kw):
        return _ShimResponse(self.s.get(url, timeout=5, **{k: v for k, v in kw.items() if k in ("cookies", "headers")}))

    def post(self, url, **kw):
        return _ShimResponse(self.s.post(url, json=kw.get("json"), timeout=5))


class _Ctx:
    def __init__(self, client):
        self.client = client
        self.surface = []
        self.endpoints = []


@pytest.fixture()
def racy_server():
    _RacyHandler.redeemed = False
    _RacyHandler.wins = 0
    server = ThreadingHTTPServer(("127.0.0.1", 0), _RacyHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server
    server.shutdown()


def test_barrier_burst_wins_the_race(racy_server):
    from zeroday.attacks.advanced import RaceCondition
    port = racy_server.server_address[1]
    client = _ShimClient(f"http://127.0.0.1:{port}")
    mod = RaceCondition  # @register returns the ready instance
    successes = mod._burst(_Ctx(client), client.base, "GET", "/redeem", "id")
    # A single correct request wins once; the barrier burst must win MANY.
    assert successes > 1, f"expected a multi-win race, got {successes}"
    assert _RacyHandler.wins == successes


def test_single_request_wins_once_no_race(racy_server):
    """Control: sequential requests each lose after the first — no false positive."""
    client = _ShimClient(f"http://127.0.0.1:{racy_server.server_address[1]}")
    first = client.get(client.base + "/redeem?id=1")
    second = client.get(client.base + "/redeem?id=1")
    assert first.status_code == 200
    assert second.status_code == 409
