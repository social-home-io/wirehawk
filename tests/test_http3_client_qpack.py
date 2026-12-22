"""HTTP/3 client: responses whose header block waits for the QPACK encoder stream, from a raw aioquic server."""

from __future__ import annotations

import asyncio
import contextlib
import re
from collections.abc import AsyncIterator

import pytest

pytest.importorskip("aioquic")

from aioquic.asyncio import serve as quic_serve
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3_ALPN, FrameType, H3Connection, encode_frame
from aioquic.h3.events import HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from wirehawk import ReadTimeout
from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion, Limits, SyncClient, Timeout

# RFC 9204: set the table's capacity to 4096, insert "x-late: yes" with a literal name.
INSERT = b"\x3f\xe1\x1f" + b"\x46x-late" + b"\x03yes"
# Required insert count 1, base 1; ":status: 200" (static 25), then the inserted entry.
BLOCKED = b"\x02\x00\xd9\x80"
PLAIN = b"\x00\x00\xd9"
BODY = b"body" * 5000


class Encoder:
    """In place of aioquic's, which would reject acknowledgements of what INSERT inserted."""

    def apply_settings(self, **settings: int) -> bytes:
        return b""

    def feed_decoder(self, data: bytes) -> None:
        pass


class Server(QuicConnectionProtocol):
    """``/blocked/<n>``: the response is complete before the header fields it refers to are inserted.

    They follow after n / 10 seconds, for ``/blocked`` with the next ``/insert``.
    Anything else gets an ordinary response.
    """

    connections = 0

    h3: H3Connection | None = None
    inserted = False

    def quic_event_received(self, event) -> None:
        if self.h3 is None:
            self.h3 = H3Connection(self._quic)
            self.h3._encoder = Encoder()
            Server.connections += 1
        for ev in self.h3.handle_event(event):
            if isinstance(ev, HeadersReceived):
                path = dict(ev.headers)[b":path"].decode()
                blocked = re.fullmatch(r"/blocked(?:/(\d+))?", path)
                block = BLOCKED if blocked else PLAIN
                frames = encode_frame(FrameType.HEADERS, block) + encode_frame(FrameType.DATA, BODY)
                self._quic.send_stream_data(ev.stream_id, frames, end_stream=True)
                if path == "/insert":
                    self.insert()
                elif blocked and blocked[1]:
                    asyncio.get_running_loop().call_later(int(blocked[1]) / 10, self.insert)
        self.transmit()

    def insert(self) -> None:
        if not self.inserted:
            self.inserted = True
            self._quic.send_stream_data(self.h3._local_encoder_stream_id, INSERT)
            self.transmit()


@contextlib.asynccontextmanager
async def server(pki) -> AsyncIterator[str]:
    config = QuicConfiguration(is_client=False, alpn_protocols=H3_ALPN)
    config.load_cert_chain(pki.server_cert, pki.server_key)
    srv = await quic_serve("127.0.0.1", 0, configuration=config, create_protocol=Server)
    try:
        yield f"https://localhost:{srv._transport.get_extra_info('sockname')[1]}"
    finally:
        srv.close()


def client_config(pki, **limits: int) -> ClientConfig:
    return ClientConfig(
        trust_env=False,
        tls=pki.client_tls(),
        http3=True,
        http_version=HTTPVersion.HTTP_3,
        limits=Limits(**limits),
    )


async def test_blocked_response_is_delivered_after_its_stream_closed(pki) -> None:
    async with server(pki) as url, AsyncClient(config=client_config(pki)) as c:
        got = await asyncio.gather(*(c.get(f"{url}/blocked/5") for _ in range(8)), c.get(url + "/"))
        assert [r.content for r in got] == [BODY] * 9
        assert [r.headers.get("x-late") for r in got] == ["yes"] * 8 + [None]


async def test_blocked_response_is_delivered_after_its_stream_closed_sync(pki) -> None:
    def run(url: str) -> None:
        with SyncClient(config=client_config(pki)) as c:
            r = c.get(f"{url}/blocked/5")
            assert (r.content, r.headers["x-late"]) == (BODY, "yes")
            assert c.get(url + "/").content == BODY

    async with server(pki) as url:
        await asyncio.to_thread(run, url)


async def test_given_up_blocked_response(pki) -> None:
    """Timed out or cancelled while blocked: the late header fields find nothing, the connection goes on."""
    async with server(pki) as url, AsyncClient(config=client_config(pki)) as c:
        assert (await c.get(url + "/")).content == BODY
        cancelled = asyncio.create_task(c.get(url + "/blocked"))
        with pytest.raises(ReadTimeout):
            await c.get(url + "/blocked", timeout=Timeout(read=0.3))
        cancelled.cancel()
        with pytest.raises(asyncio.CancelledError):
            await cancelled
        assert (await c.get(url + "/insert")).content == BODY
        r = await c.get(url + "/blocked")
        assert (r.content, r.headers["x-late"]) == (BODY, "yes")


@pytest.mark.parametrize("upload", [False, True], ids=["closed", "open"])
async def test_given_up_blocked_responses_do_not_add_up(pki, upload) -> None:
    """The fields never arrive: more requests than streams may be blocked (100) are given up on one connection.

    With an unfinished upload the stream itself is still open at that time.
    """

    async def stalled() -> AsyncIterator[bytes]:
        yield b"x"
        await asyncio.sleep(60)

    Server.connections = 0
    config = client_config(pki, pool_shards=1, max_connections=1)
    async with server(pki) as url, AsyncClient(config=config) as c:
        assert (await c.get(url + "/")).content == BODY
        for _ in range(3):
            tasks = [
                asyncio.create_task(c.post(url + "/blocked", content=stalled() if upload else None)) for _ in range(50)
            ]
            await asyncio.sleep(0.4)
            for task in tasks:
                task.cancel()
            got = await asyncio.gather(*tasks, return_exceptions=True)
            assert {type(e) for e in got} == {asyncio.CancelledError}
            assert (await c.get(url + "/")).content == BODY
        assert Server.connections == 1
