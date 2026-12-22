"""A self-contained HTTP request-smuggling lab (CL.TE) for proving the
smuggling attack module.

DO NOT deploy. Local proof-of-concept only. Run with:

    python demo/smuggle_lab.py        # front-end :5002 -> back-end :5003

Then scan the *front-end*:

    uv run zeroday http://127.0.0.1:5002 --depth 0 --no-toolchain

Architecture (deliberately vulnerable):

* **Front-end (:5002)** — honours ``Content-Length`` and ignores
  ``Transfer-Encoding``. Forwards each request to the back-end and reads back
  exactly one response.
* **Back-end (:5003)** — honours ``Transfer-Encoding: chunked`` (with full
  pipelining). A chunked body that terminates early leaves the trailing bytes
  as the start of the *next* request.

The classic CL.TE attack: a request with both headers makes the front-end and
back-end disagree on the body length, so an attacker's smuggled
``GET /__smuggle_probe__`` is processed by the back-end and its response leaks
to the next innocent request (response-queue poisoning).
"""

from __future__ import annotations

import socket
import threading
import sys

FRONTEND_PORT = 5002
BACKEND_PORT = 5003
SMUGGLE_PATH = "/__smuggle_probe__"
SMUGGLE_MARKER = b"SMUGGLED-CANARY"


def http_response(status: int, body: str, ctype: str = "text/plain") -> bytes:
    b = body.encode("utf-8")
    reason = {200: "OK", 404: "Not Found"}.get(status, "OK")
    head = (
        f"HTTP/1.1 {status} {reason}\r\n"
        f"Content-Type: {ctype}\r\n"
        f"Content-Length: {len(b)}\r\n"
        "Connection: close\r\n\r\n"
    )
    return head.encode("latin1") + b


def read_headers(sock: socket.socket, buf: bytes) -> tuple[bytes | None, bytes]:
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(65536)
        if not chunk:
            return None, buf
        buf += chunk
    head, _, rest = buf.partition(b"\r\n\r\n")
    return head, rest


def parse_head(head: bytes) -> tuple[str, dict]:
    lines = head.split(b"\r\n")
    reqline = lines[0].decode("latin1", "replace") if lines else ""
    headers: dict[bytes, bytes] = {}
    for line in lines[1:]:
        if b":" in line:
            k, v = line.split(b":", 1)
            headers[k.strip().lower()] = v.strip()
    return reqline, headers


def read_chunked(sock: socket.socket, buf: bytes) -> tuple[bytes | None, bytes, bytes]:
    """Parse a chunked body, returning (leftover_buffer, body)."""
    body = b""
    while True:
        while b"\r\n" not in buf:
            chunk = sock.recv(65536)
            if not chunk:
                return None, buf, body
            buf += chunk
        line_end = buf.find(b"\r\n")
        try:
            size = int(buf[:line_end].split(b";", 1)[0].strip() or b"0", 16)
        except ValueError:
            return None, buf, body
        buf = buf[line_end + 2:]
        if size == 0:
            if buf.startswith(b"\r\n"):
                buf = buf[2:]
            return buf, body
        while len(buf) < size + 2:
            chunk = sock.recv(65536)
            if not chunk:
                return None, buf, body
            buf += chunk
        body += buf[:size]
        buf = buf[size + 2:]


def route(reqline: str) -> bytes:
    parts = reqline.split(" ")
    path = parts[1] if len(parts) > 1 else "/"
    if path == SMUGGLE_PATH:
        return http_response(200, SMUGGLE_MARKER.decode() + ": leaked secret")
    if reqline.startswith("POST"):
        return http_response(200, "SMUGGLE-OK")
    return http_response(200, "home")


# ---------------------------------------------------------------------------
# Back-end (TE/chunked, pipelining)
# ---------------------------------------------------------------------------

def handle_backend(conn: socket.socket) -> None:
    conn.settimeout(5)
    buf = b""
    try:
        while True:
            head, buf = read_headers(conn, buf)
            if head is None:
                return
            reqline, headers = parse_head(head)
            if b"transfer-encoding" in headers and headers[b"transfer-encoding"].lower() == b"chunked":
                leftover, body = read_chunked(conn, buf)
                if leftover is None:
                    return
                buf = leftover
            else:
                cl = int(headers.get(b"content-length", b"0") or b"0")
                while len(buf) < cl:
                    chunk = conn.recv(65536)
                    if not chunk:
                        return
                    buf += chunk
                buf = buf[cl:]
            resp = route(reqline)
            conn.sendall(resp)
    except OSError:
        return
    finally:
        try:
            conn.close()
        except OSError:
            pass


def backend_loop() -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", BACKEND_PORT))
    srv.listen(50)
    print(f"[smuggle-lab] back-end (TE) on :{BACKEND_PORT}")
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle_backend, args=(conn,), daemon=True).start()


# ---------------------------------------------------------------------------
# Front-end (CL, one response per request)
# ---------------------------------------------------------------------------

def read_one_response(sock: socket.socket, buf: bytes) -> tuple[bytes | None, bytes]:
    head, buf = read_headers(sock, buf)
    if head is None:
        return None, buf
    _, headers = parse_head(head)
    cl = int(headers.get(b"content-length", b"0") or b"0")
    while len(buf) < cl:
        chunk = sock.recv(65536)
        if not chunk:
            return None, buf
        buf += chunk
    body = buf[:cl]
    buf = buf[cl:]
    return head + b"\r\n\r\n" + body, buf


def handle_frontend(client: socket.socket) -> None:
    client.settimeout(8)
    backend = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    backend.settimeout(8)
    try:
        backend.connect(("127.0.0.1", BACKEND_PORT))
    except OSError:
        client.close()
        return
    cbuf = b""
    bbuf = b""
    try:
        while True:
            head, cbuf = read_headers(client, cbuf)
            if head is None:
                return
            _, headers = parse_head(head)
            cl = int(headers.get(b"content-length", b"0") or b"0")
            while len(cbuf) < cl:
                chunk = client.recv(65536)
                if not chunk:
                    return
                cbuf += chunk
            body = cbuf[:cl]
            cbuf = cbuf[cl:]
            backend.sendall(head + b"\r\n\r\n" + body)
            resp, bbuf = read_one_response(backend, bbuf)
            if resp is None:
                return
            client.sendall(resp)
    except OSError:
        pass
    finally:
        try:
            backend.close()
        except OSError:
            pass
        try:
            client.close()
        except OSError:
            pass


def frontend_loop() -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", FRONTEND_PORT))
    srv.listen(50)
    print(f"[smuggle-lab] front-end (CL) on :{FRONTEND_PORT}")
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle_frontend, args=(conn,), daemon=True).start()


def main() -> None:
    threading.Thread(target=backend_loop, daemon=True).start()
    frontend_loop()


if __name__ == "__main__":
    main()
