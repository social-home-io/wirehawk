"""AsyncTestServer / SyncTestServer, AsyncTestClient / SyncTestClient and the server fixtures (used directly)."""

from __future__ import annotations

import errno
import os
import socket
import stat
import subprocess
import sys
import threading
from collections.abc import Callable
from dataclasses import replace
from typing import Any

import pytest
from wirehawk import URL, ConnectError, TransportError
from wirehawk.client import AsyncClient, ClientConfig, SyncClient
from wirehawk.testing import (
    AsyncTestClient,
    AsyncTestServer,
    SyncTestClient,
    SyncTestServer,
    TestClient,
    TestServer,
    WirehawkAsyncClientFactory,
    WirehawkAsyncServerFactory,
    WirehawkSyncClientFactory,
    WirehawkSyncServerFactory,
)
from wirehawk.web import (
    Application,
    AsyncRequest,
    AsyncServer,
    ExecutionMode,
    Response,
    ServerConfig,
    ServerTimeouts,
    SyncRequest,
    SyncServer,
    SyncStreamResponse,
    json_response,
)


def make_app(*, with_async: bool = True) -> Application:
    app = Application()
    app.state["events"] = []
    app.on_startup.append(lambda a: a.state["events"].append("startup"))
    app.on_cleanup.append(lambda a: a.state["events"].append("cleanup"))

    @app.get("/sync")
    def sync_handler(request: SyncRequest) -> Response:
        return json_response({"kind": "sync", "q": request.query.get("q")})

    @app.post("/echo")
    def echo(request: SyncRequest) -> Response:
        return Response(body=request.read(), content_type="application/octet-stream")

    @app.get("/stream")
    def stream(request: SyncRequest) -> SyncStreamResponse:
        resp = SyncStreamResponse(content_type="text/plain")
        resp.prepare(request)
        for i in range(3):
            resp.write(f"chunk{i};")
        resp.write_eof()
        return resp

    if with_async:

        @app.get("/async/{name}")
        async def async_handler(request: AsyncRequest) -> Response:
            return Response(text=f"hello {request.match_info['name']}")

        @app.websocket("/ws")
        async def ws(request: AsyncRequest) -> None:
            sock = await request.websocket()
            async for msg in sock:
                await sock.send_text(msg.data.upper())

    return app


def port_closed(port: int) -> bool:
    """Whether this process listens on ``port`` no more.

    Connecting would not tell: another process may have got the freed port since.
    """
    for fd in os.listdir("/dev/fd"):
        try:
            if not stat.S_ISSOCK(os.fstat(int(fd)).st_mode):
                continue
            copy = os.dup(int(fd))
            try:
                s = socket.socket(fileno=copy)
            except OSError:  # one of macOS's own, which Python can't take
                os.close(copy)
                continue
            with s:
                if s.family not in (socket.AF_INET, socket.AF_INET6) or s.getsockname()[1] != port:
                    continue
                try:
                    s.getpeername()  # a connection has a peer, a listener has none
                except OSError:
                    return False
        except OSError:  # closed meanwhile
            continue
    return True


@pytest.mark.parametrize("mode", [ExecutionMode.AUTO, ExecutionMode.THREADED])
def test_port_closed(mode: ExecutionMode) -> None:
    with SyncTestServer(make_app(with_async=mode is ExecutionMode.AUTO), mode=mode) as server:
        port = server.port
        assert not port_closed(port)
    assert port_closed(port)


def test_port_closed_keeps_nothing_open(monkeypatch: pytest.MonkeyPatch) -> None:
    """Python can't take every socket: macOS opens some of its own that make ``socket.socket()`` raise."""

    def refuse(**kwargs: object) -> None:
        raise OSError(errno.EINVAL, "refused")

    # Not how many descriptors are open, nor the calls of other threads: what an earlier test left behind may end now.
    me = threading.get_ident()
    copies: list[int] = []
    closed: list[int] = []
    dup, close = os.dup, os.close

    def note_dup(fd: int) -> int:
        copy = dup(fd)
        if threading.get_ident() == me:
            copies.append(copy)
        return copy

    def note_close(fd: int) -> None:
        if threading.get_ident() == me:
            closed.append(fd)
        close(fd)

    with socket.create_server(("127.0.0.1", 0)) as server, monkeypatch.context() as patch:
        patch.setattr(socket, "socket", refuse)
        patch.setattr(os, "dup", note_dup)
        patch.setattr(os, "close", note_close)
        assert port_closed(server.getsockname()[1])
    assert copies
    assert closed == copies


def test_port_closed_ignores_other_processes() -> None:
    code = "import socket; s = socket.create_server(('127.0.0.1', 0)); print(s.getsockname()[1], flush=True); input()"
    with subprocess.Popen([sys.executable, "-c", code], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as other:
        assert other.stdout is not None
        port = int(other.stdout.readline())
        socket.create_connection(("127.0.0.1", port), timeout=5).close()  # it does listen
        assert port_closed(port)
        other.communicate(b"\n")


# ---------------------------------------------------------------- async
async def test_test_client_async_and_sync_handlers() -> None:
    app = make_app()
    async with AsyncTestClient(AsyncTestServer(app)) as client:
        r = await client.get("/async/hawk")
        assert r.status_code == 200 and r.text == "hello hawk"
        assert (await client.get("/sync", params={"q": "x"})).json() == {"kind": "sync", "q": "x"}
        assert (await client.post("/echo", content=b"abc")).content == b"abc"
        assert client.url("/sync") == client.server.url("sync") == f"http://127.0.0.1:{client.server.port}/sync"
        assert client.app is app and app.state["events"] == ["startup"]
        port = client.server.port
    assert app.state["events"] == ["startup", "cleanup"]
    assert not client.server.started and port_closed(port)


def raw_target_app() -> Application:
    app = Application()

    @app.get("/{rest:.*}")
    def target(request: SyncRequest) -> Response:
        return Response(text=request.path_qs)

    return app


RAW_PATH = "/static/%2e%2e/../app.py"


async def test_replaced_url_path_is_sent_as_is_async() -> None:
    """The documented way to a raw request target: a URL with its path replaced is not parsed again."""
    async with AsyncTestClient(raw_target_app()) as client:
        base = URL.parse(client.url("/"))
        assert (await client.get(replace(base, path=RAW_PATH, query="a=[b]"))).text == f"{RAW_PATH}?a=[b]"
        assert (await client.get(replace(base, path=RAW_PATH), params={"n": 1})).text == f"{RAW_PATH}?n=1"
        assert (await client.get(client.url(RAW_PATH))).text == "/app.py"


def test_replaced_url_path_is_sent_as_is_sync() -> None:
    with SyncTestClient(raw_target_app()) as client:
        base = URL.parse(client.url("/"))
        assert client.get(replace(base, path=RAW_PATH, query="a=[b]")).text == f"{RAW_PATH}?a=[b]"
        assert client.get(replace(base, path=RAW_PATH), params={"n": 1}).text == f"{RAW_PATH}?n=1"
        assert client.get(client.url(RAW_PATH)).text == "/app.py"


async def test_test_client_websocket() -> None:
    async with AsyncTestClient(make_app()) as client:
        async with await client.websocket("/ws") as ws:
            await ws.send_text("hi")
            assert await ws.receive_text() == "HI"


async def test_threaded_mode_from_async_test() -> None:
    server = AsyncTestServer(make_app(with_async=False), mode=ExecutionMode.THREADED)
    assert server.threaded
    async with AsyncTestClient(server) as client:
        assert (await client.get("/sync")).json()["kind"] == "sync"
        assert "mode=threaded" in repr(server) and repr(client).startswith("<AsyncTestClient <AsyncTestServer http://")
    assert not server.started


async def test_test_server_properties_and_errors() -> None:
    server = AsyncTestServer(make_app())
    assert repr(server).startswith("<AsyncTestServer not started")
    with pytest.raises(RuntimeError, match="not started"):
        server.url("/")
    async with server:
        assert server.started and server.host == "127.0.0.1" and server.scheme == "http"
        assert server.base_url == f"http://127.0.0.1:{server.port}"
        with pytest.raises(RuntimeError, match="already started"):
            await server.start()
        assert server.started
        async with AsyncClient(trust_env=False) as c:
            assert (await c.get(server.url("/async/x"))).text == "hello x"
    await server.close()  # idempotent


async def test_failed_start_resets_the_server() -> None:
    app = make_app()  # has async handlers: invalid in threaded mode
    server = AsyncTestServer(app, mode=ExecutionMode.THREADED)
    with pytest.raises(TypeError, match="threaded mode"):
        await server.start()
    assert server.server is None
    sync_server = SyncTestServer(app, mode=ExecutionMode.THREADED)
    with pytest.raises(TypeError, match="threaded mode"):
        sync_server.start()
    assert sync_server.server is None


async def test_config_is_kept_but_listen_replaced() -> None:
    config = ServerConfig(timeouts=ServerTimeouts(shutdown_grace=0.5), server_header="test-server")
    server = AsyncTestServer(make_app(), config=config, host="127.0.0.1", port=0)
    assert server.config.timeouts.shutdown_grace == 0.5
    assert [(spec.host, spec.port) for spec in server.config.listen] == [("127.0.0.1", 0)]
    async with AsyncTestClient(server) as client:
        assert (await client.get("/sync")).headers["server"] == "test-server"


async def test_close_stops_the_owned_server_and_is_idempotent() -> None:
    client = AsyncTestClient(make_app())
    await client.start()
    port = client.server.port
    await client.close()  # AsyncClient.close(), extended: stops the server this client started
    assert not client.server.started and port_closed(port)
    await client.close()  # idempotent
    # Only the server helpers are added to AsyncClient's API: no second spelling of close().
    added = {n for n in dir(AsyncTestClient) if not n.startswith("_")} - {
        n for n in dir(AsyncClient) if not n.startswith("_")
    }
    assert added == {"app", "start", "url"}


async def test_client_does_not_close_a_server_it_did_not_start() -> None:
    async with AsyncTestServer(make_app()) as server:
        async with AsyncTestClient(server) as client:
            assert (await client.get("/sync")).status_code == 200
        assert server.started
        with SyncTestClient(SyncTestServer(make_app())) as sc:  # sync client next to it
            assert sc.get("/sync").status_code == 200


async def test_tls_server(self_signed: Any) -> None:
    server = AsyncTestServer(make_app(), tls=self_signed.server_tls())
    async with AsyncTestClient(server, verify=str(self_signed.cert)) as client:
        assert server.scheme == "https"
        r = await client.get("/async/tls")
        assert r.text == "hello tls" and r.tls is not None
        assert r.http_version == "HTTP/2"  # ALPN


@pytest.mark.parametrize("mode", [ExecutionMode.AUTO, ExecutionMode.THREADED])
async def test_async_test_server_in_both_modes(mode: ExecutionMode) -> None:
    app = make_app(with_async=mode is ExecutionMode.AUTO)
    async with AsyncTestServer(app, mode=mode) as server:
        assert server.started and server.threaded is (mode is ExecutionMode.THREADED)
        assert isinstance(server.server, AsyncServer)
        async with AsyncTestClient(server) as client:
            assert (await client.get("/sync")).json()["kind"] == "sync"
        port = server.port
    assert not server.started and port_closed(port)
    assert app.state["events"] == ["startup", "cleanup"]


async def test_async_test_client_refuses_a_sync_test_server() -> None:
    with pytest.raises(TypeError, match=r"AsyncTestClient needs an AsyncTestServer.*use SyncTestClient"):
        AsyncTestClient(SyncTestServer(make_app()))


# ---------------------------------------------------------------- sync
def test_sync_test_client_auto_mode() -> None:
    app = make_app()
    with SyncTestClient(app) as client:
        assert client.get("/async/x").text == "hello x"
        assert client.get("/sync").json()["kind"] == "sync"
        assert client.app is app and client.url("/a").endswith("/a")
        assert repr(client).startswith("<SyncTestClient <SyncTestServer http://127.0.0.1:")
        port = client.server.port
    assert port_closed(port) and app.state["events"] == ["startup", "cleanup"]


def test_sync_test_client_threaded_mode() -> None:
    server = SyncTestServer(make_app(with_async=False), mode=ExecutionMode.THREADED)
    with SyncTestClient(server) as client:
        assert client.post("/echo", content=b"x" * 10_000).content == b"x" * 10_000
    assert not server.started


@pytest.mark.parametrize("mode", [ExecutionMode.AUTO, ExecutionMode.THREADED])
def test_sync_test_client_reads_a_sync_stream(mode: ExecutionMode) -> None:
    server = SyncTestServer(make_app(with_async=False), mode=mode)
    with SyncTestClient(server) as client:
        assert client.get("/stream").text == "chunk0;chunk1;chunk2;"
        with client.stream("GET", "/stream") as r:
            assert r.headers["transfer-encoding"] == "chunked"
            assert b"".join(r.iter_bytes()) == b"chunk0;chunk1;chunk2;"


async def test_test_client_reads_a_sync_stream() -> None:
    async with AsyncTestClient(make_app()) as client:
        async with client.stream("GET", "/stream") as r:
            assert b"".join([chunk async for chunk in r.iter_bytes()]) == b"chunk0;chunk1;chunk2;"


def test_sync_server_context_manager() -> None:
    with SyncTestServer(make_app()) as server, SyncClient(trust_env=False) as c:
        assert c.get(server.url("/sync")).status_code == 200
        port = server.port
    assert port_closed(port)
    server.close()  # idempotent


def test_sync_server_with_shared_client_sees_closed_port() -> None:
    for _ in range(5):
        with SyncTestServer(make_app()) as server:
            url, port = server.url("/sync"), server.port
        with SyncClient(trust_env=False) as c:
            try:
                c.get(url)
            except ConnectError:
                return
            except TransportError:
                pass
        assert port_closed(port)  # else another process got the port and answered: try a new one
    pytest.fail("each freed port was taken at once")


@pytest.mark.parametrize("mode", [ExecutionMode.AUTO, ExecutionMode.THREADED])
def test_sync_test_server_in_both_modes(mode: ExecutionMode) -> None:
    app = make_app(with_async=mode is ExecutionMode.AUTO)
    server = SyncTestServer(app, mode=mode)
    assert repr(server).startswith("<SyncTestServer not started")
    with server:
        assert server.started and isinstance(server.server, SyncServer)
        with pytest.raises(RuntimeError, match="SyncTestServer already started"):
            server.start()
        with SyncTestClient(server) as client:
            assert client.get("/sync").json()["kind"] == "sync"
        assert server.started  # the client did not start it: it does not stop it
        port = server.port
    assert not server.started and port_closed(port)
    assert app.state["events"] == ["startup", "cleanup"]


def test_sync_test_client_refuses_an_async_test_server() -> None:
    with pytest.raises(TypeError, match=r"SyncTestClient needs a SyncTestServer.*use AsyncTestClient"):
        SyncTestClient(AsyncTestServer(make_app()))


def test_test_bases_cannot_be_instantiated() -> None:
    with pytest.raises(TypeError, match=r"TestServer is the common base.*AsyncTestServer.*SyncTestServer"):
        TestServer(make_app())
    with pytest.raises(TypeError, match=r"TestClient is the common base.*AsyncTestClient.*SyncTestClient"):
        TestClient(make_app())
    assert isinstance(SyncTestClient(make_app()), TestClient)


# ---------------------------------------------------------------- fixtures used directly
async def test_wirehawk_server_fixture(wirehawk_async_server: WirehawkAsyncServerFactory) -> None:
    server = await wirehawk_async_server(make_app())
    other = await wirehawk_async_server(make_app(with_async=False), mode=ExecutionMode.THREADED)
    async with AsyncClient(trust_env=False) as c:
        assert (await c.get(server.url("/async/a"))).text == "hello a"
        assert (await c.get(other.url("/sync"))).status_code == 200


async def test_wirehawk_client_fixture(
    wirehawk_async_client: WirehawkAsyncClientFactory, wirehawk_async_server: WirehawkAsyncServerFactory
) -> None:
    client = await wirehawk_async_client(make_app())
    assert (await client.get("/async/b")).text == "hello b"
    server = await wirehawk_async_server(make_app())
    client2 = await wirehawk_async_client(server, http2=True)
    assert client2.server is server
    client3 = await wirehawk_async_client(make_app(with_async=False), server_kwargs={"mode": ExecutionMode.THREADED})
    assert client3.server.threaded
    with pytest.raises(TypeError, match="server_kwargs"):
        await wirehawk_async_client(server, server_kwargs={"tls": None})


def test_wirehawk_sync_client_fixture(wirehawk_sync_client: WirehawkSyncClientFactory) -> None:
    client = wirehawk_sync_client(make_app())
    assert client.get("/sync").status_code == 200
    client2 = wirehawk_sync_client(make_app(with_async=False), server_kwargs={"mode": ExecutionMode.THREADED})
    assert client2.get("/sync").status_code == 200
    server = SyncTestServer(make_app())
    with server:
        client3 = wirehawk_sync_client(server)
        assert client3.get("/sync").status_code == 200
        with pytest.raises(TypeError, match="server_kwargs"):
            wirehawk_sync_client(server, server_kwargs={"tls": None})


@pytest.mark.parametrize("mode", [ExecutionMode.AUTO, ExecutionMode.THREADED])
def test_wirehawk_sync_server_fixture(wirehawk_sync_server: WirehawkSyncServerFactory, mode: ExecutionMode) -> None:
    app = make_app(with_async=mode is ExecutionMode.AUTO)
    server = wirehawk_sync_server(app, mode=mode)
    assert isinstance(server, SyncTestServer) and server.started and server.threaded is (mode is ExecutionMode.THREADED)
    with SyncClient(trust_env=False) as c:
        assert c.get(server.url("/sync")).json()["kind"] == "sync"
    with SyncTestClient(server) as client:  # a client of the fixture's server leaves it running
        assert client.get("/sync").status_code == 200
    assert server.started


def test_wirehawk_sync_server_fixture_start_error(wirehawk_sync_server: WirehawkSyncServerFactory) -> None:
    with pytest.raises(TypeError, match="threaded mode"):
        wirehawk_sync_server(make_app(), mode=ExecutionMode.THREADED)


async def test_client_fixtures_refuse_the_other_server_form(
    wirehawk_async_client: WirehawkAsyncClientFactory,
) -> None:
    with pytest.raises(
        TypeError,
        match=r"wirehawk_async_client needs an Application or an AsyncTestServer.*"
        r"use wirehawk_sync_client",
    ):
        await wirehawk_async_client(SyncTestServer(make_app()))  # type: ignore[arg-type]


def test_sync_client_fixture_refuses_an_async_server(wirehawk_sync_client: WirehawkSyncClientFactory) -> None:
    with pytest.raises(
        TypeError,
        match=r"wirehawk_sync_client needs an Application or a SyncTestServer.*"
        r"use wirehawk_async_client",
    ):
        wirehawk_sync_client(AsyncTestServer(make_app()))  # type: ignore[arg-type]


def headers_app() -> Application:
    app = Application()

    @app.get("/headers")
    async def headers(request: AsyncRequest) -> Response:
        return json_response({k.lower(): v for k, v in request.headers.items()})

    return app


async def test_client_factory_takes_config_auth_and_cookies(wirehawk_async_client: WirehawkAsyncClientFactory) -> None:
    config = ClientConfig(headers={"X-From-Config": "1"})
    client = await wirehawk_async_client(headers_app(), config=config, auth=("u", "p"), cookies={"c": "1"})
    seen = (await client.get("/headers")).json()
    assert seen["x-from-config"] == "1" and seen["authorization"] == "Basic dTpw" and seen["cookie"] == "c=1"
    assert client.config.trust_env is False  # still forced for test clients


def test_sync_client_factory_takes_config_auth_and_cookies(wirehawk_sync_client: WirehawkSyncClientFactory) -> None:
    config = ClientConfig(headers={"X-From-Config": "1"})
    client = wirehawk_sync_client(headers_app(), config=config, auth=("u", "p"), cookies={"c": "1"})
    seen = client.get("/headers").json()
    assert seen["x-from-config"] == "1" and seen["authorization"] == "Basic dTpw" and seen["cookie"] == "c=1"


def test_unused_port(wirehawk_unused_port: Callable[[], int]) -> None:
    port = wirehawk_unused_port()
    assert 0 < port < 65536
    with socket.socket() as s:
        s.bind(("127.0.0.1", port))


def test_missing_server_distribution_gives_a_clear_error(monkeypatch: pytest.MonkeyPatch) -> None:
    import wirehawk.testing

    monkeypatch.delitem(sys.modules, "wirehawk.testing.server")
    monkeypatch.delattr(wirehawk.testing, "server", raising=False)
    monkeypatch.setitem(sys.modules, "wirehawk.web", None)
    with pytest.raises(ImportError, match=r"pip install wirehawk-server"):
        wirehawk.testing.TestServer  # noqa: B018
    with pytest.raises(AttributeError, match="no attribute 'Nope'"):
        wirehawk.testing.Nope  # noqa: B018
    from wirehawk.testing import MockRouter  # mocking needs only the client

    assert MockRouter


def test_sync_start_error_in_auto_mode() -> None:
    app = make_app()

    def blocking_middleware(request: Any, handler: Any) -> Any:
        return handler(request)

    app.middlewares.append(blocking_middleware)
    server = SyncTestServer(app)
    with pytest.raises(TypeError, match="async middlewares"):
        server.start()
    assert server.server is None and not server.started


def test_sync_test_server_concurrent_starts_start_once(monkeypatch: pytest.MonkeyPatch) -> None:
    import threading
    import time

    import wirehawk.testing.server as testing_server

    class SlowSyncServer(SyncServer):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            time.sleep(0.2)  # widens the window between the started check and claiming the server
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(testing_server, "SyncServer", SlowSyncServer)
    server = SyncTestServer(make_app(with_async=False))
    barrier = threading.Barrier(2)
    outcomes: list[BaseException | None] = []

    def start() -> None:
        barrier.wait(10)
        try:
            server.start()
            outcomes.append(None)
        except BaseException as exc:
            outcomes.append(exc)

    threads = [threading.Thread(target=start, daemon=True) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(10)
    try:
        assert outcomes.count(None) == 1, outcomes
        (error,) = [o for o in outcomes if o is not None]
        assert isinstance(error, RuntimeError) and "already started" in str(error)
    finally:
        server.close()


@pytest.mark.parametrize("mode", [ExecutionMode.AUTO, ExecutionMode.THREADED])
def test_sync_test_server_start_times_out(monkeypatch: pytest.MonkeyPatch, mode: ExecutionMode) -> None:
    import asyncio

    import wirehawk.testing.server as testing_server

    monkeypatch.setattr(testing_server, "_START_TIMEOUT", 0.3)
    app = make_app(with_async=False)
    hung = [True]

    async def hang(a: Application) -> None:
        if hung.pop() if hung else False:
            await asyncio.sleep(60)

    app.on_startup.append(hang)
    server = SyncTestServer(app, mode=mode)
    with pytest.raises(TimeoutError, match=r"within 0\.3 s"):
        server.start()
    assert not server.started and server.server is None
    assert app.state["events"] == ["startup", "cleanup"]  # the hung hook was cancelled, cleanup ran
    with server:  # usable again
        assert server.started
