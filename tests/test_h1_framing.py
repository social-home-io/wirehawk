"""HTTP/1.1 framing edge cases over raw sockets."""

from __future__ import annotations

import socket

import pytest
from wirehawk.web import Application, Request, Response, ServerLimits


def _recv_all(sock: socket.socket, timeout: float) -> bytes:
    sock.settimeout(timeout)
    out = b""
    try:
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            out += chunk
    except (TimeoutError, ConnectionError):
        pass
    return out


@pytest.mark.parametrize("length", [2**63, 2**64 - 1])
@pytest.mark.parametrize("max_body_size", [0, 64 * 1024 * 1024])
def test_content_length_beyond_int64_rejected(serve, length: int, max_body_size: int) -> None:
    """A length that wraps negative as int64 must not bypass the body limits
    (it used to be buffered inline without bound and never answered)."""
    app = Application()
    hits: list[int] = []

    @app.post("/")
    async def upload(request: Request) -> Response:
        hits.append(len(await request.read()))
        return Response(text="ok")

    with serve(app, limits=ServerLimits(max_body_size=max_body_size)) as srv:
        port = int(srv.url().rsplit(":", 1)[1])
        with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
            s.sendall(f"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: {length}\r\n\r\n".encode() + b"a" * 4096)
            out = _recv_all(s, 5)
        assert out.startswith(b"HTTP/1.1 413 "), out[:100]
        assert hits == []
