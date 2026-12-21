"""HTTP/1.1 framing edge cases over raw sockets: huge Content-Length on the
server, and a client connection whose upload is still in flight when the
server answers early."""

from __future__ import annotations

import socket
import threading
import time

import pytest
from wirehawk import ReadTimeout
from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion, Limits, Timeout
from wirehawk.web import Application, AsyncRequest, Response, ServerLimits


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
    async def upload(request: AsyncRequest) -> Response:
        hits.append(len(await request.read()))
        return Response(text="ok")

    with serve(app, limits=ServerLimits(max_body_size=max_body_size)) as srv:
        port = int(srv.url().rsplit(":", 1)[1])
        with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
            s.sendall(f"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: {length}\r\n\r\n".encode() + b"a" * 4096)
            out = _recv_all(s, 5)
        assert out.startswith(b"HTTP/1.1 413 "), out[:100]
        assert hits == []


class _EarlyResponder:
    """Raw HTTP/1.1 server: answers a POST with `post_reply` (default: a
    complete keep-alive 413) right after its head, without reading the body;
    answers anything else with 200. Records every request line with its
    connection number."""

    def __init__(
        self, post_reply: bytes = b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\n\r\n", *, drain: bool = True
    ) -> None:
        self.post_reply = post_reply
        self.drain = drain  # keep reading the upload after the early reply
        self.lsock = socket.create_server(("127.0.0.1", 0))
        self.port = self.lsock.getsockname()[1]
        self.lines: list[tuple[int, bytes]] = []
        self._stop = False
        self._threads: list[threading.Thread] = []
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        n = 0
        while not self._stop:
            try:
                c, _ = self.lsock.accept()
            except OSError:
                return
            n += 1
            t = threading.Thread(target=self._serve, args=(c, n), daemon=True)
            t.start()
            self._threads.append(t)

    def _serve(self, c: socket.socket, conn_no: int) -> None:
        # Small receive buffer: the client's upload stalls quickly.
        c.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 16 * 1024)
        buf = b""
        with c:
            c.settimeout(10)
            try:
                while b"\r\n\r\n" not in buf:
                    chunk = c.recv(4096)
                    if not chunk:
                        return
                    buf += chunk
                line = buf.split(b"\r\n", 1)[0]
                self.lines.append((conn_no, line))
                if line.startswith(b"POST"):
                    c.sendall(self.post_reply)
                    # Never parse anything else on this connection: a request
                    # written into it (inside the body) would go unanswered.
                    # Drain slowly so the client's upload stays in flight.
                    c.settimeout(5)
                    try:
                        while not self._stop and (not self.drain or c.recv(16 * 1024)):
                            time.sleep(0.01)
                    except (TimeoutError, ConnectionError):
                        pass
                    return
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                # Keep the connection open for possible reuse.
                c.settimeout(3)
                try:
                    while c.recv(65536):
                        pass
                except (TimeoutError, ConnectionError):
                    pass
            except OSError:
                return

    def close(self) -> None:
        self._stop = True
        self.lsock.close()


async def test_early_response_does_not_reuse_connection_mid_upload() -> None:
    """The server answered before the request body was written: the rest of
    the body still goes out on that socket, so the next request must not be
    written into it (it used to appear inside the POST body)."""
    srv = _EarlyResponder()
    cfg = ClientConfig(
        trust_env=False,
        http_version=HTTPVersion.HTTP_1_1,
        limits=Limits(max_connections_per_host=1),
    )
    try:
        async with AsyncClient(config=cfg) as client:
            url = f"http://127.0.0.1:{srv.port}/"
            r1 = await client.post(url + "upload", content=b"\0" * (48 * 1024 * 1024))
            assert r1.status_code == 413
            r2 = await client.get(url + "next", timeout=10)
            assert r2.status_code == 200 and r2.text == "ok"
        # The GET went out on a fresh connection, never inside the POST body.
        assert [line for _, line in srv.lines] == [b"POST /upload HTTP/1.1", b"GET /next HTTP/1.1"]
        assert srv.lines[0][0] != srv.lines[1][0]
    finally:
        srv.close()


async def test_read_deadline_during_upload_is_a_read_timeout() -> None:
    """The server started answering mid-upload and then stalled, reading
    nothing more either: the deadline is a read deadline once the response
    started, so it is reported as a read timeout (not as a write timeout
    because the body was still being written)."""
    srv = _EarlyResponder(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nab", drain=False)
    cfg = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_1_1)
    try:
        async with AsyncClient(config=cfg) as client:
            start = time.monotonic()
            with pytest.raises(ReadTimeout):
                await client.post(
                    f"http://127.0.0.1:{srv.port}/upload",
                    content=b"\0" * (48 * 1024 * 1024),
                    timeout=Timeout(read=0.5, write=1),
                )
            assert time.monotonic() - start < 5
    finally:
        srv.close()


async def test_early_head_then_silence_while_the_upload_progresses() -> None:
    """The server sent its response head at once and its body only after
    consuming the whole (paced) upload: no read timeout while the upload
    still makes progress (it used to fire `read` seconds after the head)."""
    upload = 16 * 1024 * 1024
    paced = 10 * 1024 * 1024  # read at 8 MiB/s (>= 1.25 s), then the rest at full speed
    lsock = socket.create_server(("127.0.0.1", 0))
    port = lsock.getsockname()[1]

    def serve() -> None:
        c, _ = lsock.accept()
        with c:
            c.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 64 * 1024)
            c.settimeout(10)
            buf = b""
            while b"\r\n\r\n" not in buf:
                buf += c.recv(4096)
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n")
            got = len(buf.split(b"\r\n\r\n", 1)[1])
            start = time.monotonic()
            while got < upload:
                n = len(c.recv(256 * 1024))
                if not n:
                    return
                got += n
                if got < paced:
                    time.sleep(max(0.0, start + got / (8 * 1024 * 1024) - time.monotonic()))
            c.sendall(b"ok")

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    cfg = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_1_1)
    try:
        async with AsyncClient(config=cfg) as client:
            start = time.monotonic()
            r = await client.post(
                f"http://127.0.0.1:{port}/upload", content=b"\0" * upload, timeout=Timeout(read=0.5, write=1)
            )
            assert (r.status_code, r.text) == (200, "ok")
            assert time.monotonic() - start >= paced / (8 * 1024 * 1024) - 0.1  # outlived the read timeout
    finally:
        lsock.close()
        t.join(10)
