"""HTTP/2 client retries against a raw ``h2`` server (h2c prior knowledge):
a request the server guarantees it did not process (RST_STREAM
REFUSED_STREAM, GOAWAY with a last stream id below it) is replayed, any
method, a bounded number of times; other resets are not."""

from __future__ import annotations

import asyncio
import threading
from collections import Counter
from collections.abc import AsyncIterator, Awaitable, Callable
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Any

import pytest
from wirehawk import WirehawkError
from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion, Limits, SyncClient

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
        together = threading.Barrier(n)
        with SyncClient(config=config) as client, ThreadPoolExecutor(n) as threads:

            def one(i: int) -> str:
                together.wait(10)  # one burst, however long the threads take to start
                return client.request(method, f"{url}/{i}", content=b"body" if method == "POST" else None).text

            return list(threads.map(one, range(n)))

    async with _limited_server() as (seen, url):
        _check_burst(seen, await asyncio.wait_for(asyncio.to_thread(burst, url), 20), n)


class _Scripted:
    """An HTTP/2 server whose connections say their limit when the test wants, and answer when it is over."""

    def __init__(self) -> None:
        self.paths: list[list[str]] = []  # requests of each connection, in the order the connections opened
        self.conns: list[tuple[h2_connection.H2Connection, asyncio.StreamWriter]] = []
        self.streams: list[tuple[int, int]] = []  # not answered yet: connection, stream
        self.acks: list[int] = []  # SETTINGS of each connection that the client has taken in

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        conn = h2_connection.H2Connection(h2_config.H2Configuration(client_side=False))
        conn.initiate_connection()  # sent by settle()
        index = len(self.conns)
        self.conns.append((conn, writer))
        self.paths.append([])
        self.acks.append(0)
        try:
            while data := await reader.read(65536):
                for ev in conn.receive_data(data):
                    if isinstance(ev, h2_events.RequestReceived):
                        self.streams.append((index, ev.stream_id))
                        self.paths[index].append(dict(ev.headers)[b":path"].decode())
                    elif isinstance(ev, h2_events.SettingsAcknowledged):
                        self.acks[index] += 1
        except ConnectionError:
            pass
        finally:
            writer.close()

    async def settled(self, index: int, limit: int) -> None:
        """settle(), and the client knows."""
        self.settle(index, limit)
        await self.until(lambda: self.acks[index] == 2)  # of initiate_connection() and update_settings()

    def settle(self, index: int, limit: int) -> None:
        """The first SETTINGS of the connection."""
        conn, writer = self.conns[index]
        conn.update_settings({h2_settings.SettingCodes.MAX_CONCURRENT_STREAMS: limit})
        writer.write(conn.data_to_send())

    def answer(self, index: int, stream: int) -> None:
        conn, writer = self.conns[index]
        conn.send_headers(stream, [(":status", "200"), ("content-length", "2")])
        conn.send_data(stream, b"ok", end_stream=True)
        writer.write(conn.data_to_send())

    async def until(self, done: Callable[[], bool]) -> None:
        async with asyncio.timeout(5):
            while not done():
                await asyncio.sleep(0.002)


@asynccontextmanager
async def _scripted_server() -> AsyncIterator[tuple[_Scripted, str]]:
    seen = _Scripted()
    srv = await asyncio.start_server(seen.handle, "127.0.0.1", 0)
    try:
        yield seen, f"http://127.0.0.1:{srv.sockets[0].getsockname()[1]}"
    finally:
        srv.close()


@asynccontextmanager
async def _getter(form: str, max_connections: int) -> AsyncIterator[Callable[..., Awaitable[str]]]:
    """get(url, **options) of a client on one I/O thread, in either form."""
    config = ClientConfig(
        trust_env=False,
        http_version=HTTPVersion.HTTP_2,
        limits=Limits(max_connections=max_connections),
        io_threads=1,
    )
    if form == "async":
        async with AsyncClient(config=config) as client:

            async def get(url: str, **options: Any) -> str:
                return (await client.get(url, **options)).text

            yield get
        return
    with SyncClient(config=config) as sync_client:

        async def get_sync(url: str, **options: Any) -> str:
            return await asyncio.to_thread(lambda: sync_client.get(url, **options).text)

        yield get_sync


@pytest.mark.parametrize("form", ["async", "sync"])
async def test_a_higher_limit_lets_waiting_requests_go(form: str) -> None:
    """A connection of its own says that the server takes more by now: a request that waits for one goes on."""
    async with _scripted_server() as (seen, url), _getter(form, 3) as get:
        requests = [asyncio.create_task(get(f"{url}/first"))]
        await seen.until(lambda: seen.paths == [["/first"]])
        await seen.settled(0, 1)
        requests.append(asyncio.create_task(get(f"{url}/second")))  # no room on the first; this one says nothing yet
        await seen.until(lambda: seen.paths == [["/first"], ["/second"]])
        requests.append(asyncio.create_task(get(f"{url}/own", fresh_connection=True)))
        await seen.until(lambda: len(seen.paths) == 3 and seen.paths[2] == ["/own"])
        requests.append(asyncio.create_task(get(f"{url}/waits")))  # for one of the three connections
        await asyncio.sleep(0.05)
        assert sum(map(len, seen.paths)) == 3
        seen.settle(2, 50)
        await seen.until(lambda: seen.paths[1] == ["/second", "/waits"])
        seen.settle(1, 50)
        for index, stream in seen.streams:
            seen.answer(index, stream)
        assert await asyncio.wait_for(asyncio.gather(*requests), 5) == ["ok"] * 4


@pytest.mark.parametrize("form", ["async", "sync"])
async def test_a_limit_of_none_is_not_for_new_connections(form: str) -> None:
    """A server that took no request on one connection gets one on the next, before it has said anything there."""
    async with _scripted_server() as (seen, url), _getter(form, 2) as get:
        first = asyncio.create_task(get(f"{url}/first"))
        await seen.until(lambda: seen.paths == [["/first"]])
        await seen.settled(0, 0)
        second = asyncio.create_task(get(f"{url}/second"))
        await seen.until(lambda: seen.paths == [["/first"], ["/second"]])
        seen.settle(1, 50)
        for index, stream in seen.streams:
            seen.answer(index, stream)
        assert await asyncio.wait_for(asyncio.gather(first, second), 5) == ["ok"] * 2
