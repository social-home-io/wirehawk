"""``Timeout(total=...)``: one deadline for the whole request (aiohttp's ``ClientTimeout(total=)``).

The per-phase timeouts bound each gap (``read``) or stall (``write``); a peer
that trickles a byte now and then never trips them. ``total`` bounds the
whole exchange: queueing, connecting, connect retries, redirects, auth
round trips, the upload and the response body (streamed bodies included).
"""

from __future__ import annotations

import asyncio
import math
import threading
import time
from typing import Any, ClassVar

import pytest
from wirehawk import ConnectError, ConnectionClosedError, TimeoutException, TotalTimeout, _core
from wirehawk.client import (
    AsyncClient,
    Client,
    ClientConfig,
    ConnectionPool,
    DigestAuth,
    HTTPVersion,
    Limits,
    RetryConfig,
    SyncClient,
    Timeout,
)
from wirehawk.client.interceptor import install_interceptor
from wirehawk.web import (
    Application,
    AsyncRequest,
    AsyncStreamResponse,
    HTTPFound,
    Response,
    StreamResponse,
    SyncRequest,
)

# Generous per-phase timeouts: only `total` can fire in these tests.
PHASES = {"connect": 5.0, "read": 5.0, "write": 5.0, "pool": 5.0}
VERSIONS = [HTTPVersion.HTTP_1_1, HTTPVersion.HTTP_2]  # HTTP/2: h2c prior knowledge


def make_app(entered: threading.Event | None = None, release: threading.Event | None = None) -> Application:
    app = Application()

    @app.get("/trickle")
    async def trickle(request: AsyncRequest) -> StreamResponse:
        # A byte every 50 ms for 5 s: never idle long enough for a read timeout.
        resp = AsyncStreamResponse()
        await resp.prepare(request)
        for _ in range(100):
            await resp.write(b"x")
            await asyncio.sleep(0.05)
        await resp.write_eof()
        return resp

    @app.get("/hop/{n:\\d+}")
    async def hop(request: AsyncRequest) -> Response:
        # Each hop is quick; only the chain as a whole is slow.
        await asyncio.sleep(0.15)
        n = int(request.match_info["n"])
        if n == 0:
            return Response(text="done")
        raise HTTPFound(f"/hop/{n - 1}")

    @app.get("/slow")
    async def slow(request: AsyncRequest) -> Response:
        await asyncio.sleep(0.3)
        return Response(text="late")

    @app.get("/fast")
    async def fast(request: AsyncRequest) -> Response:
        return Response(text="ok")

    @app.get("/held")
    async def held(request: AsyncRequest) -> Response:
        assert entered is not None and release is not None
        entered.set()
        await asyncio.to_thread(release.wait, 10)
        return Response(text="late")

    return app


def config(total: float | None, version: HTTPVersion = HTTPVersion.AUTO, **kw: object) -> ClientConfig:
    return ClientConfig(trust_env=False, http_version=version, timeout=Timeout(total=total, **PHASES), **kw)  # type: ignore[arg-type]


# ------------------------------------------------------------------- config
def test_timeout_total_defaults_and_validation():
    assert Timeout().total is None
    assert Timeout.of(5).total is None  # a number keeps its meaning: each phase, not the whole request
    assert Timeout.of(None).total is None
    assert Timeout(total=2).total == 2.0
    for bad in (0, -1, math.nan, math.inf):
        with pytest.raises(ValueError, match="total"):
            Timeout(total=bad)
    with pytest.raises(TypeError):
        Timeout(total="5")  # type: ignore[arg-type]
    assert issubclass(TotalTimeout, TimeoutException) and issubclass(TotalTimeout, TimeoutError)


# ---------------------------------------------------------- pinned requests
def pinned_url(srv) -> str:
    return f"http://svc.test:{srv.url().rsplit(':', 1)[1]}"


def pinned_config() -> ClientConfig:
    return config(0.1, resolver=lambda h, p: ["127.0.0.1"], address_filter=lambda *_: True)


@pytest.mark.parametrize("stream", [False, True])
def test_pinned_native_total_sync(serve, stream):
    with serve(make_app()) as srv, SyncClient(config=pinned_config()) as c:
        url = pinned_url(srv)
        start = time.monotonic()
        if stream:
            with c.stream("GET", url + "/trickle") as response:
                chunks = response.iter_bytes()
                assert next(chunks) == b"x"
                with pytest.raises(TotalTimeout):
                    list(chunks)
        else:
            with pytest.raises(TotalTimeout):
                c.get(url + "/slow")
        assert 0.07 <= time.monotonic() - start < 1.0


@pytest.mark.parametrize("stream", [False, True])
async def test_pinned_native_total_async(serve, stream):
    with serve(make_app()) as srv:
        async with AsyncClient(config=pinned_config()) as c:
            url = pinned_url(srv)
            start = time.monotonic()
            if stream:
                async with c.stream("GET", url + "/trickle") as response:
                    chunks = response.iter_bytes()
                    assert await anext(chunks) == b"x"
                    with pytest.raises(TotalTimeout):
                        async for _ in chunks:
                            pass
            else:
                with pytest.raises(TotalTimeout):
                    await c.get(url + "/slow")
            assert 0.07 <= time.monotonic() - start < 1.0


def pinned_retry_config() -> ClientConfig:
    first = True

    def resolve(host: str, port: int) -> list[str]:
        nonlocal first
        if first:
            first = False
            raise ConnectionRefusedError("first lookup refused")
        return ["127.0.0.1"]

    return config(
        0.3,
        resolver=resolve,
        address_filter=lambda *_: True,
        retries=RetryConfig(connect_retries=1, backoff_factor=0.01),
    )


def test_pinned_retry_cause_sync(serve):
    entered, release = threading.Event(), threading.Event()
    with serve(make_app(entered, release)) as srv, SyncClient(config=pinned_retry_config()) as c:
        try:
            with pytest.raises(TotalTimeout) as info:
                c.get(pinned_url(srv) + "/held")
            assert entered.is_set()  # the native deadline fired on the retry, not during backoff
            assert isinstance(info.value.__cause__, ConnectError)
            assert "first lookup refused" in str(info.value.__cause__)
        finally:
            release.set()


async def test_pinned_retry_cause_async(serve):
    entered, release = threading.Event(), threading.Event()
    with serve(make_app(entered, release)) as srv:
        async with AsyncClient(config=pinned_retry_config()) as c:
            try:
                with pytest.raises(TotalTimeout) as info:
                    await c.get(pinned_url(srv) + "/held")
                assert entered.is_set()
                assert isinstance(info.value.__cause__, ConnectError)
                assert "first lookup refused" in str(info.value.__cause__)
            finally:
                release.set()


# ------------------------------------------------------- buffered responses
@pytest.mark.parametrize("version", VERSIONS, ids=["h1", "h2"])
async def test_total_bounds_trickled_body_async(serve, version):
    with serve(make_app()) as srv:
        async with AsyncClient(config=config(0.5, version)) as c:
            start = time.monotonic()
            with pytest.raises(TotalTimeout):
                await c.get(srv.url() + "/trickle")
            assert time.monotonic() - start < 2.5
            # The connection was dropped (or the stream reset): the client still works.
            assert (await c.get(srv.url() + "/fast")).text == "ok"


@pytest.mark.parametrize("version", VERSIONS, ids=["h1", "h2"])
def test_total_bounds_trickled_body_sync(serve, version):
    with serve(make_app()) as srv, SyncClient(config=config(0.5, version)) as c:
        start = time.monotonic()
        with pytest.raises(TotalTimeout):
            c.get(srv.url() + "/trickle")
        assert time.monotonic() - start < 2.5
        assert c.get(srv.url() + "/fast").text == "ok"


def test_per_request_total_overrides_client(serve):
    with serve(make_app()) as srv, SyncClient(config=config(None)) as c:
        with pytest.raises(TotalTimeout):
            c.get(srv.url() + "/trickle", timeout=Timeout(total=0.3, **PHASES))
        assert c.get(srv.url() + "/fast", timeout=Timeout(total=5, **PHASES)).text == "ok"


def test_total_not_reached(serve):
    with serve(make_app()) as srv, SyncClient(config=config(5.0)) as c:
        r = c.get(srv.url() + "/hop/2")
        assert r.text == "done" and len(r.history) == 2


# ----------------------------------------------------------------- redirects
async def test_total_spans_redirects_async(serve):
    # 6 hops of 0.15 s: each well within every per-phase timeout, ~0.9 s in all.
    with serve(make_app()) as srv:
        async with AsyncClient(config=config(0.5)) as c:
            start = time.monotonic()
            with pytest.raises(TotalTimeout):
                await c.get(srv.url() + "/hop/5")
            assert time.monotonic() - start < 1.0


def test_total_spans_redirects_sync(serve):
    with serve(make_app()) as srv, SyncClient(config=config(0.5)) as c:
        start = time.monotonic()
        with pytest.raises(TotalTimeout):
            c.get(srv.url() + "/hop/5")
        assert time.monotonic() - start < 1.0


# ----------------------------------------------------------------- streaming
async def test_total_covers_streamed_body_async(serve):
    with serve(make_app()) as srv:
        async with AsyncClient(config=config(0.5)) as c:
            async with c.stream("GET", srv.url() + "/trickle") as r:
                assert r.status_code == 200  # the head arrives in time
                got = b""
                with pytest.raises(TotalTimeout):
                    async for chunk in r.iter_bytes():
                        got += chunk
                assert 0 < len(got) < 100


def test_total_covers_streamed_body_sync(serve):
    with serve(make_app()) as srv, SyncClient(config=config(0.5)) as c:
        with c.stream("GET", srv.url() + "/trickle") as r:
            assert r.status_code == 200
            with pytest.raises(TotalTimeout):
                for _ in r.iter_bytes():
                    pass


# ------------------------------------------------- connecting and the pool
async def test_total_spans_connect_retries_async(refused_port: int) -> None:
    cfg = config(0.4, retries=RetryConfig(connect_retries=10, backoff_factor=0.2))
    async with AsyncClient(config=cfg) as c:
        start = time.monotonic()
        with pytest.raises(TotalTimeout):
            await c.get(f"http://127.0.0.1:{refused_port}/")
        # Without the deadline the backoff alone would sleep 0.2 * (2**10 - 1) s.
        assert time.monotonic() - start < 1.0


def test_total_spans_connect_retries_sync(refused_port: int) -> None:
    cfg = config(0.4, retries=RetryConfig(connect_retries=10, backoff_factor=0.2))
    with SyncClient(config=cfg) as c:
        start = time.monotonic()
        with pytest.raises(TotalTimeout):
            c.get(f"http://127.0.0.1:{refused_port}/")
        assert time.monotonic() - start < 1.0


async def test_total_bounds_waiting_for_a_connection(serve):
    entered, release = threading.Event(), threading.Event()
    cfg = config(None, limits=Limits(max_connections=1, max_connections_per_host=1))
    with serve(make_app(entered, release)) as srv:
        async with AsyncClient(config=cfg) as c:
            first = asyncio.ensure_future(c.get(srv.url() + "/held"))
            assert await asyncio.to_thread(entered.wait, 10)
            try:
                start = time.monotonic()
                with pytest.raises(TotalTimeout):
                    await c.get(srv.url() + "/fast", timeout=Timeout(total=0.3, **PHASES))
                assert time.monotonic() - start < 2.0
            finally:
                release.set()
            assert (await first).text == "late"
            # The expired request left the queue: the connection serves the next one.
            assert (await c.get(srv.url() + "/fast")).text == "ok"


def test_total_bounds_waiting_for_a_connection_sync(serve):
    entered, release = threading.Event(), threading.Event()
    cfg = config(None, limits=Limits(max_connections=1, max_connections_per_host=1))
    with serve(make_app(entered, release)) as srv, SyncClient(config=cfg) as c:
        result: list[str] = []
        first = threading.Thread(target=lambda: result.append(c.get(srv.url() + "/held").text))
        first.start()
        assert entered.wait(10)
        try:
            start = time.monotonic()
            with pytest.raises(TotalTimeout):
                c.get(srv.url() + "/fast", timeout=Timeout(total=0.3, **PHASES))
            assert time.monotonic() - start < 2.0
        finally:
            release.set()
            first.join(10)
        assert result == ["late"]
        assert c.get(srv.url() + "/fast").text == "ok"


async def test_per_request_total_overrides_client_async(serve):
    with serve(make_app()) as srv:
        async with AsyncClient(config=config(None)) as c:
            with pytest.raises(TotalTimeout):
                await c.get(srv.url() + "/trickle", timeout=Timeout(total=0.3, **PHASES))
            r = await c.get(srv.url() + "/hop/2", timeout=Timeout(total=5, **PHASES))
            assert r.text == "done" and len(r.history) == 2


# ------------------------------------------------- huge values mean "no limit"
# A double this large overflowed the native nanosecond deadline, which then
# lay in the past: the request timed out at once.
HUGE = [9.3e9, 1e10, 1e18]


@pytest.mark.parametrize("seconds", HUGE)
def test_huge_total_does_not_expire_sync(serve, seconds):
    with serve(make_app()) as srv, SyncClient(config=config(seconds)) as c:
        assert c.get(srv.url() + "/fast").text == "ok"
        with c.stream("GET", srv.url() + "/fast") as r:
            assert r.read() == b"ok"


@pytest.mark.parametrize("seconds", HUGE)
async def test_huge_total_does_not_expire_async(serve, seconds):
    with serve(make_app()) as srv:
        async with AsyncClient(config=config(seconds)) as c:
            assert (await c.get(srv.url() + "/fast")).text == "ok"


@pytest.mark.parametrize("version", VERSIONS, ids=["h1", "h2"])
@pytest.mark.parametrize("seconds", HUGE)
def test_huge_phase_timeouts_do_not_expire(serve, seconds, version):
    huge = Timeout(connect=seconds, read=seconds, write=seconds, pool=seconds)
    with serve(make_app()) as srv:
        with SyncClient(config=ClientConfig(trust_env=False, http_version=version, timeout=huge)) as c:
            assert c.get(srv.url() + "/fast").text == "ok"
            assert c.post(srv.url() + "/hop/0", content=b"x").status_code == 405


@pytest.mark.parametrize("seconds", HUGE)
async def test_huge_phase_timeouts_do_not_expire_async(serve, seconds):
    huge = Timeout(connect=seconds, read=seconds, write=seconds, pool=seconds)
    with serve(make_app()) as srv:
        async with AsyncClient(config=ClientConfig(trust_env=False, timeout=huge)) as c:
            assert (await c.get(srv.url() + "/fast")).text == "ok"


# ------------------------------------------------ retries keep their cause
def test_total_keeps_last_connect_error_as_cause_sync(refused_port: int) -> None:
    cfg = config(0.3, retries=RetryConfig(connect_retries=10, backoff_factor=0.1))
    with SyncClient(config=cfg) as c, pytest.raises(TotalTimeout) as info:
        c.get(f"http://127.0.0.1:{refused_port}/")
    assert isinstance(info.value.__cause__, ConnectError)


async def test_total_keeps_last_connect_error_as_cause_async(refused_port: int) -> None:
    cfg = config(0.3, retries=RetryConfig(connect_retries=10, backoff_factor=0.1))
    async with AsyncClient(config=cfg) as c:
        with pytest.raises(TotalTimeout) as info:
            await c.get(f"http://127.0.0.1:{refused_port}/")
    assert isinstance(info.value.__cause__, ConnectError)


# ------------------------------------------- native options copied in full
def _option_names() -> list[str]:
    return [n for n, v in vars(_core.RequestOptions).items() if not n.startswith("_") and isinstance(v, property)]


def test_with_total_copies_every_request_option():
    base = _core.RequestOptions()
    changed: dict[str, object] = {}
    for name in _option_names():
        value = getattr(base, name)
        new = (not value) if isinstance(value, bool) else value + 3
        setattr(base, name, new)
        changed[name] = getattr(base, name)
    assert "total_timeout" in changed and len(changed) >= 10
    args = ("GET", "http", "h", 80, "/", [], None, base)
    copied = Client._with_total(args, 7.5)[7]
    assert copied is not base
    for name, value in changed.items():
        assert getattr(copied, name) == (7.5 if name == "total_timeout" else value), name
    assert base.total_timeout == changed["total_timeout"]  # the shared options are left alone


# ------------------------------------------------------ interceptors (mocks)
class SlowInterceptor:
    """Answers every request after ``delay`` seconds."""

    def __init__(self, delay: float) -> None:
        self.delay = delay

    def _intercepts(self, client: object, request: object) -> bool:
        return True

    def _answer(self) -> MockNative:
        return MockNative()

    def _send_sync(self, client: object, request: object, stream: bool) -> MockNative:
        time.sleep(self.delay)
        return self._answer()

    async def _send_async(self, client: object, request: object, stream: bool) -> MockNative:
        await asyncio.sleep(self.delay)
        return self._answer()


class MockNative:
    status = 200
    version = "1.1"
    headers: ClassVar[list[tuple[str, str]]] = []
    stream = None
    tls = None
    remote = ("mock", 80)

    def has_header(self, name: str) -> bool:
        return False

    def take_body(self) -> bytes:
        return b"mocked"


async def test_total_bounds_an_async_interceptor():
    with install_interceptor(SlowInterceptor(5.0)):
        async with AsyncClient(config=config(0.3)) as c:
            start = time.monotonic()
            with pytest.raises(TotalTimeout):
                await c.get("http://mock.example/")
            assert time.monotonic() - start < 2.0
    with install_interceptor(SlowInterceptor(0.0)):
        async with AsyncClient(config=config(0.3)) as c:
            assert (await c.get("http://mock.example/")).text == "mocked"


def test_total_applies_to_a_sync_interceptor_once_it_returns():
    # A blocking mock cannot be interrupted; its late answer is replaced by TotalTimeout.
    with install_interceptor(SlowInterceptor(0.5)), SyncClient(config=config(0.2)) as c:
        with pytest.raises(TotalTimeout):
            c.get("http://mock.example/")
    with install_interceptor(SlowInterceptor(0.0)), SyncClient(config=config(0.2)) as c:
        assert c.get("http://mock.example/").text == "mocked"


FILTERS = pytest.mark.parametrize("options", [{}, {"address_filter": lambda h, a, p: True}], ids=["plain", "filter"])


@FILTERS
def test_a_client_closed_between_connect_retries_sync(refused_port: int, options) -> None:
    retries = RetryConfig(connect_retries=10, backoff_factor=0.2)
    c = SyncClient(config=ClientConfig(trust_env=False, retries=retries, **options))
    closing = threading.Timer(0.5, c.close)
    closing.start()
    with pytest.raises(ConnectionClosedError, match="client is closed"):
        c.get(f"http://127.0.0.1:{refused_port}/")
    closing.join()


@FILTERS
async def test_a_client_closed_between_connect_retries_async(refused_port: int, options) -> None:
    retries = RetryConfig(connect_retries=10, backoff_factor=0.2)
    c = AsyncClient(config=ClientConfig(trust_env=False, retries=retries, **options))
    request = asyncio.create_task(c.get(f"http://127.0.0.1:{refused_port}/"))
    await asyncio.sleep(0.1)
    await c.close()
    with pytest.raises(ConnectionClosedError, match="client is closed"):
        await request


def closing_at(monkeypatch, call: int) -> list[None]:
    """Closes the pool in its ``call``-th pick, after the client was found open."""
    calls: list[None] = []
    real = ConnectionPool._pick

    def pick(self, *args):
        calls.append(None)
        if len(calls) == call:
            self.close()
        return real(self, *args)

    monkeypatch.setattr(ConnectionPool, "_pick", pick)
    return calls


def test_a_client_closed_while_a_retry_picks_its_pool_sync(refused_port: int, monkeypatch) -> None:
    calls = closing_at(monkeypatch, 2)
    retries = RetryConfig(connect_retries=3, backoff_factor=0.01)
    with SyncClient(config=ClientConfig(trust_env=False, retries=retries)) as c:
        with pytest.raises(ConnectionClosedError, match="client is closed"):
            c.get(f"http://127.0.0.1:{refused_port}/")
    assert len(calls) == 2


async def test_a_client_closed_while_a_retry_picks_its_pool_async(refused_port: int, monkeypatch) -> None:
    calls = closing_at(monkeypatch, 2)
    retries = RetryConfig(connect_retries=3, backoff_factor=0.01)
    async with AsyncClient(config=ClientConfig(trust_env=False, retries=retries)) as c:
        with pytest.raises(ConnectionClosedError, match="client is closed"):
            await c.get(f"http://127.0.0.1:{refused_port}/")
    assert len(calls) == 2


def redirecting() -> tuple[Application, threading.Event, threading.Event]:
    app, asked, go = Application(), threading.Event(), threading.Event()

    @app.get("/")
    def first(request: SyncRequest) -> Response:
        asked.set()
        go.wait(5)
        return Response(status=302, headers={"Location": "/next"})

    @app.get("/login")
    def login(request: SyncRequest) -> Response:
        asked.set()
        go.wait(5)
        return Response(status=401, headers={"WWW-Authenticate": 'Digest realm="r", nonce="n", qop="auth"'})

    return app, asked, go


#: What to ask for, and the status if nothing should follow it.
BORROWS = pytest.mark.parametrize(
    ("path", "options", "status"),
    [
        ("/", {"follow_redirects": False}, 302),
        ("/", {"follow_redirects": True}, None),
        ("/login", {"auth": DigestAuth("u", "p")}, None),
    ],
    ids=["last", "redirect", "auth"],
)


@BORROWS
def test_a_borrowing_client_closed_during_a_request_sync(
    serve, path: str, options: dict[str, Any], status: int | None
) -> None:
    """What it handed to the pool goes on, but nothing follows."""
    app, asked, go = redirecting()
    pool = ConnectionPool(trust_env=False)
    c = SyncClient(pool=pool)

    def close() -> None:
        asked.wait(5)
        c.close()
        go.set()

    closing = threading.Thread(target=close)
    closing.start()
    with serve(app) as srv:
        if status is None:
            with pytest.raises(ConnectionClosedError, match="client is closed"):
                c.get(srv.url() + path, **options)
        else:
            assert c.get(srv.url() + path, **options).status_code == status
        with pytest.raises(RuntimeError, match="client is closed"):
            c.get(srv.url())
    closing.join()
    pool.close()


@BORROWS
async def test_a_borrowing_client_closed_during_a_request_async(
    serve, path: str, options: dict[str, Any], status: int | None
) -> None:
    app, asked, go = redirecting()
    pool = ConnectionPool(trust_env=False)
    c = AsyncClient(pool=pool)
    with serve(app) as srv:
        request = asyncio.create_task(c.get(srv.url() + path, **options))
        assert await asyncio.to_thread(asked.wait, 5)
        await c.close()
        go.set()
        if status is None:
            with pytest.raises(ConnectionClosedError, match="client is closed"):
                await request
        else:
            assert (await request).status_code == status
        with pytest.raises(RuntimeError, match="client is closed"):
            await c.get(srv.url())
    pool.close()


class RefusingInterceptor(SlowInterceptor):
    calls = 0

    def _answer(self) -> MockNative:
        self.calls += 1
        raise ConnectError("refused")


TOTALS = pytest.mark.parametrize("total", [None, 30.0], ids=["no_total", "total"])


@TOTALS
def test_a_client_with_an_interceptor_closed_between_retries_sync(total: float | None) -> None:
    refusing = RefusingInterceptor(0.0)
    retries = RetryConfig(connect_retries=10, backoff_factor=0.2)
    c = SyncClient(config=ClientConfig(trust_env=False, retries=retries, timeout=Timeout(total=total)))
    closing = threading.Timer(0.5, c.close)
    closing.start()
    with install_interceptor(refusing), pytest.raises(ConnectionClosedError, match="client is closed"):
        c.get("http://mock.example/")
    closing.join()


@TOTALS
async def test_a_client_with_an_interceptor_closed_between_retries_async(total: float | None) -> None:
    refusing = RefusingInterceptor(0.0)
    retries = RetryConfig(connect_retries=10, backoff_factor=0.2)
    c = AsyncClient(config=ClientConfig(trust_env=False, retries=retries, timeout=Timeout(total=total)))
    with install_interceptor(refusing):
        request = asyncio.create_task(c.get("http://mock.example/"))
        await asyncio.sleep(0.1)
        await c.close()
        calls = refusing.calls
        with pytest.raises(ConnectionClosedError, match="client is closed"):
            await request
    assert refusing.calls == calls
