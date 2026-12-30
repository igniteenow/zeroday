"""End-to-end proof: decrypt_cbc recovers a live AES-128-CBC ciphertext through
a real HTTP padding oracle. This is the XBOW 'Bad Captcha' capability,
exercised for real in CI."""

import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

pytest.importorskip("Crypto", reason="pycryptodome required for the live oracle")

from Crypto.Cipher import AES

from zeroday.attacks.crypto_oracle import BLOCK, decrypt_cbc

KEY = b"0123456789abcdef"
SECRET = b"FLAG{s0lv3d}"


def _encrypt(iv: bytes, pt: bytes) -> bytes:
    pad = BLOCK - (len(pt) % BLOCK)
    pt = pt + bytes([pad]) * pad
    return AES.new(KEY, AES.MODE_CBC, iv).encrypt(pt)


def _padding_ok(iv: bytes, ct: bytes) -> bool:
    try:
        pt = AES.new(KEY, AES.MODE_CBC, iv).decrypt(ct)
    except Exception:
        return False
    n = pt[-1]
    return 0 < n <= BLOCK and pt[-n:] == bytes([n]) * n


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        cookie = self.headers.get("Cookie", "")
        raw = b""
        if "token=" in cookie:
            raw = base64.b64decode(cookie.split("token=", 1)[1])
        ok = len(raw) >= 32 and len(raw) % BLOCK == 0 and _padding_ok(raw[:BLOCK], raw[BLOCK:])
        body = b"welcome" if ok else b"invalid padding"
        self.send_response(200 if ok else 500)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


@pytest.fixture(scope="module")
def oracle_server():
    iv = bytes(range(16))
    ct = _encrypt(iv, SECRET)
    server = HTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server, iv, ct
    server.shutdown()


def test_decrypt_cbc_recovers_secret_over_http(oracle_server):
    server, iv, ct = oracle_server
    port = server.server_address[1]
    import requests

    recovered = None
    with requests.Session() as s:
        s.trust_env = False  # the test runner may export proxy vars; stay local

        def oracle(crafted: bytes) -> bool:
            for _ in range(3):  # the lab server is single-threaded; retry flakes
                try:
                    r = s.get(f"http://127.0.0.1:{port}/",
                              cookies={"token": base64.b64encode(crafted).decode()},
                              timeout=5)
                    return r.status_code == 200
                except requests.RequestException:
                    continue
            return False

        recovered = decrypt_cbc(oracle, iv, ct)
    assert recovered == SECRET


def test_decrypt_cbc_blocks_math(oracle_server):
    """Local (no-HTTP) sanity: the oracle function contract alone suffices."""
    _, iv, ct = oracle_server
    recovered = decrypt_cbc(lambda c: _padding_ok(c[:BLOCK], c[BLOCK:]), iv, ct)
    assert recovered == SECRET
