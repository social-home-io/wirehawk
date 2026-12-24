"""The background HTTP/3 connection stays within the connection limits, and requests don't wait for it."""

from __future__ import annotations

import asyncio
import contextlib
import os
import socket
import threading
import time
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from typing import Any

import pytest
from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion, Limits, SyncClient, Timeout
from wirehawk.web import Application, AsyncRequest, AsyncStreamResponse, Response

LIMITS = ["max_connections", "max_connections_per_host"]


def config(pki: Any, **limits: int) -> ClientConfig:
    """Whoever waits for the silent HTTP/3 port waits for 20 seconds."""
    return ClientConfig(
        trust_env=False,
        tls=pki.client_tls(),
        http2=False,
        http3=True,
        limits=Limits(pool_shards=1, **limits),
        timeout=Timeout(connect=20, pool=20),
    )


def make_app(alt_svc: str | None = None) -> tuple[Application, threading.Event]:
    app, end = Application(), threading.Event()

    @app.get("/")
    async def index(request: AsyncRequest) -> Response:
        return Response(text="ok", headers={"Alt-Svc": alt_svc} if alt_svc else {})

    @app.get("/port")
    async def port(request: AsyncRequest) -> Response:
        """The client's: tells connections apart."""
        await asyncio.sleep(0.03)
        return Response(text=str(request.remote_address.port), headers={"Alt-Svc": alt_svc} if alt_svc else {})

    @app.get("/stream")
    async def stream(request: AsyncRequest) -> AsyncStreamResponse:
        response = AsyncStreamResponse()
        await response.prepare(request)
        await response.write(b"first")
        while not end.is_set():
            await asyncio.sleep(0.02)
        return response

    return app, end


@contextlib.contextmanager
def silent_http3(serve: Any, pki: Any) -> Iterator[tuple[str, threading.Event]]:
    """A server that advertises HTTP/3 on a port where nobody answers."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.bind(("127.0.0.1", 0))
        app, end = make_app(f'h3=":{udp.getsockname()[1]}"; ma=60')
        with serve(app, tls=pki.server_tls()) as srv:
            try:
                yield srv.url(host="localhost"), end
            finally:
                end.set()


def pool_of(c: AsyncClient | SyncClient) -> Any:
    ((pool,),) = (group.pools for group in c._pool._groups.values())
    return pool


@pytest.mark.parametrize("limit", LIMITS)
def test_no_race_without_room_sync(serve, pki, limit):
    with silent_http3(serve, pki) as (url, _), SyncClient(config=config(pki, **{limit: 1})) as c:
        for _ in range(3):
            assert c.get(url + "/").http_version == "HTTP/1.1"
            assert pool_of(c).connection_count == 1


@pytest.mark.parametrize("limit", LIMITS)
async def test_no_race_without_room_async(serve, pki, limit):
    with silent_http3(serve, pki) as (url, _):
        async with AsyncClient(config=config(pki, **{limit: 1})) as c:
            for _ in range(3):
                assert (await c.get(url + "/")).http_version == "HTTP/1.1"
                assert pool_of(c).connection_count == 1


@pytest.mark.parametrize("limit", LIMITS)
def test_a_request_takes_the_slot_of_a_race_sync(serve, pki, limit):
    with silent_http3(serve, pki) as (url, end), SyncClient(config=config(pki, **{limit: 2})) as c:
        c.get(url + "/")
        with c.stream("GET", url + "/stream") as held:
            chunks = held.iter_bytes()
            assert next(iter(chunks)) == b"first"
            assert pool_of(c).connection_count == 2  # the race is on
            started = time.monotonic()
            assert c.get(url + "/").http_version == "HTTP/1.1"
            assert time.monotonic() - started < 10
            assert pool_of(c).connection_count == 2
            end.set()


@pytest.mark.parametrize("limit", LIMITS)
async def test_a_request_takes_the_slot_of_a_race_async(serve, pki, limit):
    with silent_http3(serve, pki) as (url, end):
        async with AsyncClient(config=config(pki, **{limit: 2})) as c:
            await c.get(url + "/")
            async with c.stream("GET", url + "/stream") as held:
                assert await anext(aiter(held.iter_bytes())) == b"first"
                assert pool_of(c).connection_count == 2
                async with asyncio.timeout(10):
                    assert (await c.get(url + "/")).http_version == "HTTP/1.1"
                assert pool_of(c).connection_count == 2
                end.set()


def test_a_request_to_another_server_takes_the_slot_of_a_race_sync(serve, pki):
    app, _ = make_app()
    with silent_http3(serve, pki) as (url, end), serve(app) as other:
        with SyncClient(config=config(pki, max_connections=2)) as c:
            c.get(url + "/")
            with c.stream("GET", url + "/stream"):
                assert pool_of(c).connection_count == 2
                started = time.monotonic()
                assert c.get(other.url() + "/").text == "ok"
                assert time.monotonic() - started < 10
                assert pool_of(c).connection_count == 2
                end.set()


async def test_a_request_to_another_server_takes_the_slot_of_a_race_async(serve, pki):
    app, _ = make_app()
    with silent_http3(serve, pki) as (url, end), serve(app) as other:
        async with AsyncClient(config=config(pki, max_connections=2)) as c:
            await c.get(url + "/")
            async with c.stream("GET", url + "/stream"):
                assert pool_of(c).connection_count == 2
                async with asyncio.timeout(10):
                    assert (await c.get(other.url() + "/")).text == "ok"
                assert pool_of(c).connection_count == 2
                end.set()


def udp_sockets() -> int:
    """How many this process has open."""
    count = 0
    for fd in os.listdir("/proc/self/fd"):
        with contextlib.suppress(OSError):
            if os.readlink(f"/proc/self/fd/{fd}").startswith("socket:"):
                with socket.socket(fileno=os.dup(int(fd))) as s:
                    count += s.type == socket.SOCK_DGRAM and s.family in (socket.AF_INET, socket.AF_INET6)
    return count


def until(condition: Any, seconds: float = 5) -> None:
    deadline = time.monotonic() + seconds
    while not condition():
        assert time.monotonic() < deadline
        time.sleep(0.01)


async def until_async(condition: Any, seconds: float = 5) -> None:
    async with asyncio.timeout(seconds):
        while not condition():
            await asyncio.sleep(0.01)


LINUX = pytest.mark.skipif(not os.path.exists("/proc/self/fd"), reason="counts sockets with /proc")


@LINUX
def test_a_race_that_gave_way_leaves_nothing_behind_sync(serve, pki):
    """Its dial ends at once, and its server is forgotten once the TCP connection is gone too."""
    app, other_end = make_app()
    with silent_http3(serve, pki) as (url, end), serve(app) as other:
        with SyncClient(config=config(pki, max_connections=2)) as c:
            before = udp_sockets()
            c.get(url + "/")
            with c.stream("GET", url + "/stream"):
                until(lambda: udp_sockets() == before + 1)
            pool = pool_of(c)
            until(lambda: pool.connection_count == 1)  # not read: that closed the connection. Only the race
            with c.stream("GET", other.url() + "/stream"), c.stream("GET", other.url() + "/stream"):
                assert (pool.connection_count, pool.origins) == (2, 1)
                until(lambda: udp_sockets() == before, 1)
                other_end.set()
            end.set()


@LINUX
async def test_a_race_that_gave_way_leaves_nothing_behind_async(serve, pki):
    app, other_end = make_app()
    with silent_http3(serve, pki) as (url, end), serve(app) as other:
        async with AsyncClient(config=config(pki, max_connections=2)) as c:
            before = udp_sockets()
            await c.get(url + "/")
            async with c.stream("GET", url + "/stream"):
                await until_async(lambda: udp_sockets() == before + 1)
            pool = pool_of(c)
            await until_async(lambda: pool.connection_count == 1)
            async with c.stream("GET", other.url() + "/stream"), c.stream("GET", other.url() + "/stream"):
                assert (pool.connection_count, pool.origins) == (2, 1)
                await until_async(lambda: udp_sockets() == before, 1)
                other_end.set()
            end.set()


@LINUX
def test_closing_the_client_ends_the_race_sync(serve, pki):
    with silent_http3(serve, pki) as (url, _):
        before = udp_sockets()
        with SyncClient(config=config(pki)) as c:
            for _ in range(2):
                c.get(url + "/")
            until(lambda: udp_sockets() == before + 1)
        until(lambda: udp_sockets() == before, 1)


@LINUX
async def test_closing_the_client_ends_the_race_async(serve, pki):
    with silent_http3(serve, pki) as (url, _):
        before = udp_sockets()
        async with AsyncClient(config=config(pki)) as c:
            for _ in range(2):
                await c.get(url + "/")
            await until_async(lambda: udp_sockets() == before + 1)
        await until_async(lambda: udp_sockets() == before, 1)


@pytest.mark.parametrize("limit", LIMITS)
def test_overlapping_requests_keep_their_connections_sync(serve, pki, limit):
    """They need the slot of the race each time: it must not cost them an idle connection each time."""
    with silent_http3(serve, pki) as (url, _), SyncClient(config=config(pki, **{limit: 2})) as c:
        c.get(url + "/")
        with ThreadPoolExecutor(2) as threads:
            ports = {r.text for _ in range(20) for r in list(threads.map(c.get, [url + "/port"] * 2))}
    assert len(ports) <= 4  # 21 if every pair starts a race


@pytest.mark.parametrize("limit", LIMITS)
async def test_overlapping_requests_keep_their_connections_async(serve, pki, limit):
    ports = set()
    with silent_http3(serve, pki) as (url, _):
        async with AsyncClient(config=config(pki, **{limit: 2})) as c:
            await c.get(url + "/")
            for _ in range(20):
                ports |= {r.text for r in await asyncio.gather(*(c.get(url + "/port") for _ in range(2)))}
    assert len(ports) <= 4


@LINUX
def test_a_race_that_gave_way_is_tried_again_sync(serve, pki):
    """HTTP/3 of that server doesn't count as broken."""
    with silent_http3(serve, pki) as (url, end), SyncClient(config=config(pki, max_connections=2)) as c:
        before = udp_sockets()
        c.get(url + "/")
        with c.stream("GET", url + "/stream") as held:
            until(lambda: udp_sockets() == before + 1)
            c.get(url + "/")  # takes the slot of the race
            until(lambda: udp_sockets() == before)
            end.set()
            held.read()
        until(lambda: c.get(url + "/").is_success and udp_sockets() == before + 1)


@LINUX
async def test_a_race_that_gave_way_is_tried_again_async(serve, pki):
    with silent_http3(serve, pki) as (url, end):
        async with AsyncClient(config=config(pki, max_connections=2)) as c:
            before = udp_sockets()
            await c.get(url + "/")
            async with c.stream("GET", url + "/stream") as held:
                await until_async(lambda: udp_sockets() == before + 1)
                await c.get(url + "/")
                await until_async(lambda: udp_sockets() == before)
                end.set()
                await held.read()
            async with asyncio.timeout(5):
                while udp_sockets() == before:
                    await c.get(url + "/")


@pytest.mark.parametrize("limit", LIMITS)
def test_an_idle_connection_makes_room_for_the_race_sync(serve, pki, limit):
    app, end = make_app()
    cfg = config(pki, **{limit: 2})
    with serve(app, tls=pki.server_tls(), http3=True) as srv, SyncClient(config=cfg) as c:
        url = srv.url(host="localhost")
        streams = [c.stream("GET", url + "/stream", http_version=HTTPVersion.HTTP_1_1) for _ in range(2)]
        with streams[0] as one, streams[1] as two:
            end.set()
            assert one.read() == two.read() == b"first"
        assert pool_of(c).connection_count == 2
        deadline = time.monotonic() + 10
        while c.get(url + "/").http_version != "HTTP/3":
            assert pool_of(c).connection_count <= 2
            assert time.monotonic() < deadline
            time.sleep(0.02)


@pytest.mark.parametrize("limit", LIMITS)
async def test_an_idle_connection_makes_room_for_the_race_async(serve, pki, limit):
    app, end = make_app()
    cfg = config(pki, **{limit: 2})
    with serve(app, tls=pki.server_tls(), http3=True) as srv:
        async with AsyncClient(config=cfg) as c, asyncio.timeout(10):
            url = srv.url(host="localhost")
            streams = [c.stream("GET", url + "/stream", http_version=HTTPVersion.HTTP_1_1) for _ in range(2)]
            async with streams[0] as one, streams[1] as two:
                end.set()
                assert await one.read() == await two.read() == b"first"
            assert pool_of(c).connection_count == 2
            while (await c.get(url + "/")).http_version != "HTTP/3":
                assert pool_of(c).connection_count <= 2
                await asyncio.sleep(0.02)


#: What a client with this limit does before its TCP connection expires: it knows of HTTP/3, but has not tried it.
BEFORE = pytest.mark.parametrize(("limit", "requests"), [(1, 3), (0, 1)], ids=["limit-of-1", "no-limit"])


def expiring(pki: Any, limit: int) -> ClientConfig:
    return replace(config(pki), limits=Limits(pool_shards=1, max_connections=limit, keepalive_expiry=0.3))


@BEFORE
def test_http3_once_the_idle_connection_expired_sync(serve, pki, limit, requests):
    """As docs/client.md says."""
    app, _ = make_app()
    with (
        serve(app, tls=pki.server_tls(), http3=True) as srv,
        SyncClient(config=expiring(pki, limit)) as c,
    ):
        url = srv.url(host="localhost") + "/"
        assert [c.get(url).http_version for _ in range(requests)] == ["HTTP/1.1"] * requests
        until(lambda: not pool_of(c).connection_count)
        assert c.get(url).http_version == "HTTP/3"


@BEFORE
async def test_http3_once_the_idle_connection_expired_async(serve, pki, limit, requests):
    app, _ = make_app()
    with serve(app, tls=pki.server_tls(), http3=True) as srv:
        async with AsyncClient(config=expiring(pki, limit)) as c:
            url = srv.url(host="localhost") + "/"
            assert [(await c.get(url)).http_version for _ in range(requests)] == ["HTTP/1.1"] * requests
            await until_async(lambda: not pool_of(c).connection_count)
            assert (await c.get(url)).http_version == "HTTP/3"


#: Connect timeouts of the first request; one with 20 seconds comes next.
CONNECT = pytest.mark.parametrize("connect", [20, 3])


@BEFORE
@CONNECT
def test_a_silent_http3_leaves_time_for_tcp_sync(serve, pki, limit, requests, connect):
    with silent_http3(serve, pki) as (url, _), SyncClient(config=expiring(pki, limit)) as c:
        for _ in range(requests):
            c.get(url + "/")
        until(lambda: not pool_of(c).connection_count)
        started = time.monotonic()
        with ThreadPoolExecutor(2) as threads:
            first = threads.submit(c.get, url + "/", timeout=Timeout(connect=connect, pool=20))
            time.sleep(0.1)
            assert c.get(url + "/").http_version == first.result().http_version == "HTTP/1.1"
        assert time.monotonic() - started < 5
        started = time.monotonic()
        assert c.get(url + "/").http_version == "HTTP/1.1"  # it is known now that nobody answers
        assert time.monotonic() - started < 1.5  # another try takes 2 seconds


@BEFORE
@CONNECT
async def test_a_silent_http3_leaves_time_for_tcp_async(serve, pki, limit, requests, connect):
    with silent_http3(serve, pki) as (url, _):
        async with AsyncClient(config=expiring(pki, limit)) as c:
            for _ in range(requests):
                await c.get(url + "/")
            await until_async(lambda: not pool_of(c).connection_count)
            async with asyncio.timeout(5):
                r, other = await asyncio.gather(
                    c.get(url + "/", timeout=Timeout(connect=connect, pool=20)), c.get(url + "/")
                )
            assert r.http_version == other.http_version == "HTTP/1.1"
            async with asyncio.timeout(1.5):  # another try takes 2 seconds
                assert (await c.get(url + "/")).http_version == "HTTP/1.1"


@BEFORE
def test_a_request_with_less_time_joins_the_dial_sync(serve, pki, limit, requests):
    """The dial began for a request with much time. The later one needs some of its own for TCP."""
    with silent_http3(serve, pki) as (url, _), SyncClient(config=expiring(pki, limit)) as c:
        for _ in range(requests):
            c.get(url + "/")
        until(lambda: not pool_of(c).connection_count)
        with ThreadPoolExecutor(1) as threads:
            first = threads.submit(c.get, url + "/")
            time.sleep(0.2)
            assert c.get(url + "/", timeout=Timeout(connect=1.6, pool=20)).http_version == "HTTP/1.1"
            assert first.result().http_version == "HTTP/1.1"


@BEFORE
async def test_a_request_with_less_time_joins_the_dial_async(serve, pki, limit, requests):
    with silent_http3(serve, pki) as (url, _):
        async with AsyncClient(config=expiring(pki, limit)) as c:
            for _ in range(requests):
                await c.get(url + "/")
            await until_async(lambda: not pool_of(c).connection_count)
            first = asyncio.create_task(c.get(url + "/"))
            await asyncio.sleep(0.2)
            r = await c.get(url + "/", timeout=Timeout(connect=1.6, pool=20))
            assert r.http_version == (await first).http_version == "HTTP/1.1"


def test_no_request_waits_for_http3_between_two_races_sync(serve, pki):
    """There is a TCP connection, so HTTP/3 is tried in the background only, also after a race gave way."""
    with silent_http3(serve, pki) as (url, end), SyncClient(config=config(pki, max_connections_per_host=2)) as c:
        c.get(url + "/")
        with c.stream("GET", url + "/stream"):
            c.get(url + "/")  # takes the slot of the race
            with c.stream("GET", url + "/stream"):
                pass  # not read: that closes the connection
            until(lambda: pool_of(c).connection_count == 1)
            started = time.monotonic()
            assert c.get(url + "/").http_version == "HTTP/1.1"
            assert time.monotonic() - started < 1  # HTTP/3 would be tried for 2 seconds
            end.set()


async def test_no_request_waits_for_http3_between_two_races_async(serve, pki):
    with silent_http3(serve, pki) as (url, end):
        async with AsyncClient(config=config(pki, max_connections_per_host=2)) as c:
            await c.get(url + "/")
            async with c.stream("GET", url + "/stream"):
                await c.get(url + "/")
                async with c.stream("GET", url + "/stream"):
                    pass
                await until_async(lambda: pool_of(c).connection_count == 1)
                async with asyncio.timeout(1):
                    assert (await c.get(url + "/")).http_version == "HTTP/1.1"
                end.set()


@LINUX
def test_a_dial_that_timed_out_leaves_nothing_behind_sync(serve, pki):
    with silent_http3(serve, pki) as (url, _), SyncClient(config=expiring(pki, 0)) as c:
        before = udp_sockets()
        c.get(url + "/")
        until(lambda: not pool_of(c).connection_count)
        assert c.get(url + "/").http_version == "HTTP/1.1"
        until(lambda: udp_sockets() <= before, 1)  # (one of an earlier test may still have closed)


@LINUX
async def test_a_dial_that_timed_out_leaves_nothing_behind_async(serve, pki):
    with silent_http3(serve, pki) as (url, _):
        async with AsyncClient(config=expiring(pki, 0)) as c:
            before = udp_sockets()
            await c.get(url + "/")
            await until_async(lambda: not pool_of(c).connection_count)
            assert (await c.get(url + "/")).http_version == "HTTP/1.1"
            await until_async(lambda: udp_sockets() <= before, 1)  # (one of an earlier test may still have closed)
