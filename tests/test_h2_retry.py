"""HTTP/2 client retries against a raw ``h2`` server (h2c prior knowledge):
a request the server guarantees it did not process (RST_STREAM
REFUSED_STREAM, GOAWAY with a last stream id below it) is replayed, any
method, a bounded number of times; other resets are not."""

from __future__ import annotations

import asyncio
from collections import Counter
from collections.abc import AsyncIterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from dataclasses import dataclass, field

import pytest
from wirehawk import WirehawkError
from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion, SyncClient

h2_config = pytest.importorskip("h2.config")
h2_connection = pytest.importorskip("h2.connection")
h2_events = pytest.importorskip("h2.events")
h2_settings = pytest.importorskip("h2.settings")
h2_errors = pytest.importorskip("h2.errors")
h2_exceptions = pytest.importorskip("h2.exceptions")


@dataclass
class _State:
    mode: str  # "refused" | "goaway" | "cancel"
    fail_times: int
    conns: int = 0
    requests: list[tuple[int, int, str]] = field(default_factory=list)  # (conn, stream, method)


async def _handle(state: _State, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    state.conns += 1
    conn_no = state.conns
    conn = h2_connection.H2Connection(h2_config.H2Configuration(client_side=False))
    conn.initiate_connection()
    writer.write(conn.data_to_send())
    try:
        while data := await reader.read(65536):
            for ev in conn.receive_data(data):
                if not isinstance(ev, h2_events.RequestReceived):
                    continue
                method = dict(ev.headers)[b":method"].decode()
                state.requests.append((conn_no, ev.stream_id, method))
                if state.fail_times > 0:
                    state.fail_times -= 1
                    if state.mode == "refused":
                        conn.reset_stream(ev.stream_id, h2_errors.ErrorCodes.REFUSED_STREAM)
                    elif state.mode == "goaway":
                        conn.close_connection(error_code=0, last_stream_id=0)
                    else:
                        conn.reset_stream(ev.stream_id, h2_errors.ErrorCodes.CANCEL)
                else:
                    conn.send_headers(ev.stream_id, [(":status", "200"), ("content-length", "2")])
                    conn.send_data(ev.stream_id, b"ok", end_stream=True)
            writer.write(conn.data_to_send())
            await writer.drain()
    except (ConnectionError, h2_exceptions.ProtocolError):
        pass
    finally:
        writer.close()


@asynccontextmanager
async def _server(mode: str, fail_times: int = 1) -> AsyncIterator[tuple[_State, str]]:
    state = _State(mode, fail_times)
    srv = await asyncio.start_server(lambda r, w: _handle(state, r, w), "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    try:
        yield state, f"http://127.0.0.1:{port}/x"
    finally:
        srv.close()


def _client() -> AsyncClient:
    return AsyncClient(config=ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_2))


@pytest.mark.parametrize("method", ["GET", "POST"])
async def test_refused_stream_is_retried(method: str) -> None:
    async with _server("refused") as (state, url), _client() as client:
        r = await asyncio.wait_for(client.request(method, url, content=b"body" if method == "POST" else None), 10)
        assert r.status_code == 200 and r.text == "ok" and r.http_version == "HTTP/2"
    assert [m for _, _, m in state.requests] == [method, method]


@pytest.mark.parametrize("method", ["GET", "POST"])
async def test_goaway_below_stream_retried_on_new_connection(method: str) -> None:
    async with _server("goaway") as (state, url), _client() as client:
        r = await asyncio.wait_for(client.request(method, url, content=b"body" if method == "POST" else None), 10)
        assert r.status_code == 200 and r.text == "ok"
    assert [m for _, _, m in state.requests] == [method, method]
    assert state.requests[0][0] != state.requests[1][0]  # a new connection


async def test_persistent_refusal_stops_after_three_retries() -> None:
    async with _server("refused", fail_times=100) as (state, url), _client() as client:
        with pytest.raises(WirehawkError):
            await asyncio.wait_for(client.post(url, content=b"body"), 10)
    assert len(state.requests) == 4  # the attempt plus three retries


async def test_cancelled_post_is_not_replayed() -> None:
    """RST_STREAM(CANCEL) gives no guarantee the request was not processed:
    a non-idempotent request must fail instead of running twice."""
    async with _server("cancel") as (state, url), _client() as client:
        with pytest.raises(WirehawkError):
            await asyncio.wait_for(client.post(url, content=b"body"), 10)
    assert [m for _, _, m in state.requests] == ["POST"]


@dataclass
class _Limited:
    """What a server saw that allows one stream per connection, and says so only once requests are there."""

    attempts: Counter[bytes] = field(default_factory=Counter)  # by path
    refused: int = 0


async def _handle_limited(seen: _Limited, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    conn = h2_connection.H2Connection(h2_config.H2Configuration(client_side=False))
    conn.initiate_connection()
    conn.update_settings({h2_settings.SettingCodes.MAX_CONCURRENT_STREAMS: 1})
    answering: asyncio.Task[None] | None = None

    async def answer(stream: int) -> None:
        await asyncio.sleep(0.01)
        conn.send_headers(stream, [(":status", "200"), ("content-length", "2")])
        conn.send_data(stream, b"ok", end_stream=True)
        writer.write(conn.data_to_send())

    try:
        while data := await reader.read(65536):
            # (Once the client has acknowledged the limit, this raises if it ignores it.)
            for ev in conn.receive_data(data):
                if not isinstance(ev, h2_events.RequestReceived):
                    continue
                seen.attempts[dict(ev.headers)[b":path"]] += 1
                if answering is not None and not answering.done():
                    seen.refused += 1
                    conn.reset_stream(ev.stream_id, h2_errors.ErrorCodes.REFUSED_STREAM)
                else:
                    answering = asyncio.create_task(answer(ev.stream_id))
            if seen.attempts:
                writer.write(conn.data_to_send())
                await writer.drain()
    except ConnectionError:
        pass
    finally:
        writer.close()


@asynccontextmanager
async def _limited_server() -> AsyncIterator[tuple[_Limited, str]]:
    seen = _Limited()
    srv = await asyncio.start_server(lambda r, w: _handle_limited(seen, r, w), "127.0.0.1", 0, backlog=512)
    try:
        yield seen, f"http://127.0.0.1:{srv.sockets[0].getsockname()[1]}"
    finally:
        srv.close()


def _check_burst(seen: _Limited, answers: list[str], n: int) -> None:
    assert answers == ["ok"] * n
    assert len(seen.attempts) == n
    assert seen.refused > 0  # the first connection couldn't know
    # Once the server has told its limit, no other connection has to find out by itself.
    assert max(seen.attempts.values()) <= 2


@pytest.mark.parametrize("method", ["GET", "POST"])
async def test_burst_beyond_an_unknown_stream_limit(method: str) -> None:
    n = 200
    async with _limited_server() as (seen, url), _client() as client:

        async def one(i: int) -> str:
            r = await client.request(method, f"{url}/{i}", content=b"body" if method == "POST" else None)
            return r.text

        answers = await asyncio.wait_for(asyncio.gather(*(one(i) for i in range(n))), 20)
        _check_burst(seen, answers, n)


@pytest.mark.parametrize("method", ["GET", "POST"])
async def test_burst_beyond_an_unknown_stream_limit_sync(method: str) -> None:
    n = 200

    def burst(url: str) -> list[str]:
        config = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_2)
        with SyncClient(config=config) as client, ThreadPoolExecutor(n) as threads:

            def one(i: int) -> str:
                return client.request(method, f"{url}/{i}", content=b"body" if method == "POST" else None).text

            return list(threads.map(one, range(n)))

    async with _limited_server() as (seen, url):
        _check_burst(seen, await asyncio.wait_for(asyncio.to_thread(burst, url), 20), n)
