"""How an HTTP/1 response body ends, and which transfer codings the client understands."""

from __future__ import annotations

import socket
import struct
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager, suppress

import pytest
from wirehawk import ConnectionClosedError, ProtocolError
from wirehawk.client import AsyncClient, SyncClient

BODY = b"no length, the end of the connection ends it" * 4000  # several reads


@contextmanager
def upstream(answer: bytes, *, reset: bool = False, tls=None, close_notify: bool = True) -> Iterator[str]:
    """Sends ``answer`` to every request, then ends the connection."""
    with socket.create_server(("127.0.0.1", 0)) as listener:

        def serve(sock: socket.socket) -> None:
            with sock:
                sock.recv(65536)
                sock.sendall(answer)
                if reset:
                    time.sleep(0.2)  # the client takes what arrived first
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                elif tls is not None and close_notify:
                    sock.unwrap()

        def run() -> None:
            while True:
                try:
                    conn, _ = listener.accept()
                except OSError:
                    return
                with suppress(OSError):  # a client that refuses the answer may close first
                    serve(conn if tls is None else tls.wrap_socket(conn, server_side=True))

        threading.Thread(target=run, daemon=True).start()
        try:
            scheme = "http" if tls is None else "https"
            yield f"{scheme}://localhost:{listener.getsockname()[1]}/"
        finally:
            listener.close()


@pytest.mark.parametrize("version", ["1.0", "1.1"])
@pytest.mark.parametrize("body", [b"", BODY], ids=["empty", "body"])
async def test_the_end_of_the_connection_ends_the_body(version, body):
    with upstream(f"HTTP/{version} 200 OK\r\nX-A: b\r\n\r\n".encode() + body) as url:
        with SyncClient(trust_env=False) as c:
            for _ in range(2):  # and the connection is not used again
                r = c.get(url)
                assert (r.status_code, r.content) == (200, body)
            with c.stream("GET", url) as r:
                assert b"".join(r.iter_bytes()) == body
        async with AsyncClient(trust_env=False) as c:
            for _ in range(2):
                r = await c.get(url)
                assert (r.status_code, r.content) == (200, body)
            async with c.stream("GET", url) as r:
                assert b"".join([chunk async for chunk in r.iter_bytes()]) == body


@pytest.mark.parametrize(
    ("answer", "reset"),
    [
        (b"HTTP/1.1 200 OK\r\n\r\nsome of it", True),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\nsome of it", False),
        (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\na\r\nsome of it\r\n", False),
        (b"HTTP/1.1 200 OK\r\nX-Half: a he", False),
        (b"HTTP/1.1 103 Early Hints\r\n\r\n", False),
    ],
    ids=["reset", "length", "chunked", "head", "interim"],
)
async def test_a_response_cut_short_is_an_error(answer, reset):
    with upstream(answer, reset=reset) as url:
        with SyncClient(trust_env=False) as c, pytest.raises(ConnectionClosedError):
            c.get(url)
        async with AsyncClient(trust_env=False) as c:
            with pytest.raises(ConnectionClosedError):
                await c.get(url)


@pytest.mark.parametrize("close_notify", [True, False])
def test_over_tls_only_close_notify_ends_the_body(pki, close_notify):
    """Anyone on the path can end the TCP connection, so that alone proves nothing."""
    import ssl

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(pki.server_cert, pki.server_key)
    with (
        upstream(b"HTTP/1.1 200 OK\r\n\r\nbody", tls=ctx, close_notify=close_notify) as url,
        SyncClient(trust_env=False, tls=pki.client_tls()) as c,
    ):
        if close_notify:
            assert c.get(url).content == b"body"
        else:
            with pytest.raises(ConnectionClosedError):
                c.get(url)


@pytest.mark.parametrize("coding", ["gzip, chunked", "gzip", "chunked, chunked"])
async def test_an_unknown_transfer_coding_is_refused(coding):
    """Removing only the chunks would hand out a body that is still encoded."""
    answer = f"HTTP/1.1 200 OK\r\nTransfer-Encoding: {coding}\r\n\r\n4\r\nabcd\r\n0\r\n\r\n".encode()
    with upstream(answer) as url:
        with SyncClient(trust_env=False) as c, pytest.raises(ProtocolError):
            c.get(url)
        async with AsyncClient(trust_env=False) as c:
            with pytest.raises(ProtocolError):
                await c.get(url)
