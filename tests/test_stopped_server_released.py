"""What an application keeps of its requests doesn't keep the application, once its server has stopped."""

from __future__ import annotations

import asyncio
import errno
import gc
import os
import socket
import stat
import subprocess
import sys
import threading
import time
import weakref
from collections import Counter
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from test_cov_web_websocket import _h2_frames, _h2_open
from test_http3_hardening import h3_port, open_websocket, peer
from wirehawk._runtime.engine import EngineProvider
from wirehawk.client import ClientConfig, SyncClient
from wirehawk.web import (
    Application,
    AsyncRequest,
    AsyncServer,
    ExecutionConfig,
    ExecutionMode,
    ListenConfig,
    ServerTimeouts,
    SyncRequest,
    SyncServer,
    TLSConfig,
)
from wirehawk.websocket import WebSocketClosed, WSMsgType


def keeping(form: str, kind: str) -> Application:
    """An application whose handler refers to what it keeps: a cycle through the native server while that runs."""
    app = Application()
    kept: list[Any] = []

    async def handle_async(request: AsyncRequest) -> None:
        ws = await request.websocket()
        kept.append(ws if kind == "websocket" else request)
        await ws.send_text("hi")
        async for _ in ws:
            pass

    def handle_sync(request: SyncRequest) -> None:
        ws = request.websocket()
        kept.append(ws if kind == "websocket" else request)
        ws.send_text("hi")
        for _ in ws:
            pass

    app.router.add_route("GET", "/ws", handle_async if form == "async" else handle_sync)
    return app


@pytest.mark.parametrize("kind", ["websocket", "request"])
@pytest.mark.parametrize("form", ["async", "sync", "threaded"])
def test_a_kept_websocket_does_not_keep_its_server(serve, form: str, kind: str) -> None:
    app = keeping(form, kind)
    mode = ExecutionMode.THREADED if form == "threaded" else ExecutionMode.AUTO
    with serve(app, mode=mode) as srv, SyncClient(config=ClientConfig(trust_env=False)) as c:
        ws = c.websocket(srv.url().replace("http", "ws", 1) + "/ws")
        assert ws.receive_text(5) == "hi"
        ws.close()
    ref = weakref.ref(app)
    del app, srv
    eventually(lambda: ref() is None)


@pytest.mark.parametrize("kind", ["websocket", "request"])
@pytest.mark.parametrize("form", ["async", "sync", "threaded"])
async def test_a_kept_websocket_does_not_keep_its_async_server(form: str, kind: str) -> None:
    app = keeping(form, kind)
    mode = ExecutionMode.THREADED if form == "threaded" else ExecutionMode.AUTO
    config = replace(app.config, listen=(ListenConfig(host="127.0.0.1", port=0),), execution=ExecutionConfig(mode=mode))
    server = AsyncServer(app, config)
    await server.start()
    url = f"ws://127.0.0.1:{server.addresses[0].port}/ws"

    def talk() -> None:
        with SyncClient(config=ClientConfig(trust_env=False)) as c:
            ws = c.websocket(url)
            assert ws.receive_text(5) == "hi"
            ws.close()

    await asyncio.to_thread(talk)
    await server.stop()
    ref = weakref.ref(app)
    del app, server
    until = time.monotonic() + 5
    while ref() is not None:
        assert time.monotonic() < until
        gc.collect()
        await asyncio.sleep(0.01)


def eventually(condition: Callable[[], bool]) -> None:
    until = time.monotonic() + 5
    while not condition():
        assert time.monotonic() < until
        gc.collect()
        time.sleep(0.01)


def described(fd: int) -> str:
    mode = os.fstat(fd).st_mode
    if not stat.S_ISSOCK(mode):
        try:
            return os.readlink(f"/proc/self/fd/{fd}")
        except OSError:  # no /proc: macOS
            return stat.filemode(mode)
    copy = os.dup(fd)
    try:
        s = socket.socket(fileno=copy)
    except OSError:  # one of macOS's own, which Python can't take
        os.close(copy)
        raise
    with s:
        ends = []
        for end in (s.getsockname, s.getpeername):
            try:
                ends.append(str(end()))
            except OSError:
                ends.append("-")
        listens = " listening" if s.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) else ""
        return f"socket {s.family.name} {s.type.name}{listens} {ends[0]} to {ends[1]}"


def descriptors() -> dict[int, str]:
    """The open descriptors of this process and what each of them is."""
    found = {}
    for name in os.listdir("/dev/fd"):
        try:
            found[int(name)] = described(int(name))
        except OSError:  # the one that listed the directory, or one that a thread closed meanwhile
            continue
    return found


def test_describing_descriptors_keeps_nothing_open(monkeypatch: pytest.MonkeyPatch) -> None:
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
        assert server.fileno() not in descriptors()
    assert copies
    assert closed == copies


def settled() -> dict[int, str]:
    """The descriptors that stay after a first server: those of the client's shared engine and of the interpreter."""
    seen = []
    until = time.monotonic() + 0.2
    while not seen or time.monotonic() < until:
        gc.collect()
        seen.append(descriptors())
        time.sleep(0.01)
    return min(seen, key=len)


def released(once: Callable[[], None], kept: list[Any], patience: float = 5) -> None:
    """Three more servers leave no descriptor that the first one did not leave, whatever ``kept`` has of them.

    For a process of its own (see :func:`alone`). A failure names the descriptors that are new.
    """
    once()
    kept.clear()
    before = settled()
    for _ in range(3):
        once()
    until = time.monotonic() + patience
    while len(now := descriptors()) > len(before):
        if time.monotonic() > until:
            new = Counter(what for fd, what in now.items() if before.get(fd) != what)
            threads = sorted(thread.name for thread in threading.enumerate())
            sys.exit(f"{len(now) - len(before)} descriptors stayed open: {dict(new)}; threads: {threads}")
        gc.collect()
        time.sleep(0.01)
    assert len(kept) == 3


class Serving:
    """What the ``serve`` fixture gives, for a process without fixtures."""

    def __init__(self, app: Application, *, tls: TLSConfig | None = None, http3: bool = False, **config: Any) -> None:
        listen = ListenConfig(host="127.0.0.1", port=0, tls=tls, http3=http3)
        self.server = SyncServer(app, replace(app.config, listen=(listen,), **config))

    def __enter__(self) -> Serving:
        self.server.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.server.stop()

    def url(self) -> str:
        address = self.server.addresses[0]
        return f"{address.scheme}://{address.host}:{address.port}"


def reused(kept: list[Any], form: str = "async") -> Application:
    """One application for several servers. It keeps the WebSockets, which have a message nobody took."""
    app = Application()

    async def ws(request: AsyncRequest) -> None:
        ws = await request.websocket()
        kept.append(ws)
        await ws.send_text("hi")
        while not ws.closed:
            await asyncio.sleep(0.005)

    def sync_ws(request: SyncRequest) -> None:
        ws = request.websocket()
        kept.append(ws)
        ws.send_text("hi")
        while not ws.closed:
            time.sleep(0.005)

    app.websocket("/{path:.*}")(ws if form == "async" else sync_ws)
    return app


GRACE = {"timeouts": ServerTimeouts(shutdown_grace=0.2)}


def over_http1(form: str) -> None:
    kept: list[Any] = []
    app = reused(kept, form)
    mode = ExecutionMode.THREADED if form == "threaded" else ExecutionMode.AUTO
    execution = ExecutionConfig(mode=mode)

    def once() -> None:
        with Serving(app, execution=execution, **GRACE) as srv, SyncClient(config=ClientConfig(trust_env=False)) as c:
            ws = c.websocket(srv.url().replace("http", "ws", 1) + "/x")
            assert ws.receive_text(5) == "hi"
            ws.send_text("unread")
            ws.close()

    released(once, kept)
    if form != "async":  # what is left still answers, without the engine
        for ws in kept:
            assert ws.receive(5).type is WSMsgType.TEXT
            assert ws.receive(5).type is WSMsgType.CLOSE
            assert ws.close_code == 1000
            with pytest.raises(WebSocketClosed):
                ws.send_text("late")
            ws.close()
            ws.abort()


def over_http2(patience: str = "5") -> None:
    kept: list[Any] = []
    app = reused(kept)

    def once() -> None:
        with Serving(app, **GRACE) as srv:
            with socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), timeout=5) as s:
                s.sendall(_h2_open("websocket"))
                assert next(data for kind, stream, data in _h2_frames(s) if stream == 1 and kind == 0)
            eventually(lambda: kept[-1].closed)

    released(once, kept, float(patience))


def over_http3(ca: str, cert: str, key: str) -> None:
    kept: list[Any] = []
    app = reused(kept)
    tls = TLSConfig(cert_file=Path(cert), key_file=Path(key), ca_file=Path(ca), use_system_store=False)

    async def once() -> None:
        with Serving(app, tls=tls, http3=True, **GRACE) as srv:
            async with peer(h3_port(srv), ca) as p:
                await open_websocket(p, "/x")

    released(lambda: asyncio.run(once()), kept)


def with_engines_kept(patience: str) -> None:
    """What the count is there to catch: something keeps the engine of every server."""
    engines = []
    dedicated = EngineProvider.dedicated

    def keeping_it(threads: int) -> Any:
        engines.append(dedicated(threads))
        return engines[-1]

    EngineProvider.dedicated = staticmethod(keeping_it)  # type: ignore[method-assign]
    over_http2(patience)


SCENARIOS = {"http1": over_http1, "http2": over_http2, "http3": over_http3, "engines kept": with_engines_kept}


def alone(scenario: str, *args: str) -> subprocess.CompletedProcess[str]:
    """Runs a scenario in a process of its own, where every descriptor is one of its servers or its client.

    The process of the tests also has what other tests left in it, and late in a run every collection
    of its many objects takes long. A test that collects often then runs into the limit of
    pytest-timeout inside a collection, in a weakref callback, where the exception is only reported.
    pytest keeps that exception until the test ends, with the frames it passed and the server in
    them: the descriptors of that server never go.
    """
    code = "import sys, test_stopped_server_released as t; t.SCENARIOS[sys.argv[1]](*sys.argv[2:])"
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)}
    return subprocess.run(
        [sys.executable, "-c", code, scenario, *args], capture_output=True, text=True, timeout=25, env=env, check=False
    )


counts_descriptors = pytest.mark.skipif(not os.path.isdir("/dev/fd"), reason="counts descriptors")


@counts_descriptors
@pytest.mark.timeout(30)
@pytest.mark.parametrize("form", ["async", "sync", "threaded"])
def test_kept_websockets_do_not_keep_the_engines_of_their_servers(form: str) -> None:
    done = alone("http1", form)
    assert done.returncode == 0, done.stderr


@counts_descriptors
@pytest.mark.timeout(30)
def test_kept_websockets_do_not_keep_the_engines_of_their_servers_http2() -> None:
    done = alone("http2")
    assert done.returncode == 0, done.stderr


@counts_descriptors
@pytest.mark.timeout(30)
def test_kept_websockets_do_not_keep_the_engines_of_their_servers_http3(pki: Any) -> None:
    done = alone("http3", str(pki.ca), str(pki.server_cert), str(pki.server_key))
    assert done.returncode == 0, done.stderr


@counts_descriptors
@pytest.mark.timeout(30)
def test_an_engine_that_is_kept_is_noticed() -> None:
    done = alone("engines kept", "0.5")
    assert done.returncode == 1, done.stderr
    assert "descriptors stayed open: {'" in done.stderr


async def test_a_kept_async_websocket_answers_without_its_engine(serve) -> None:
    """Its loop goes with the server: the calls come from this one."""
    app, kept = Application(), []

    @app.websocket("/ws")
    async def ws(request: AsyncRequest) -> None:
        kept.append(await request.websocket())
        while not kept[0].closed:
            await asyncio.sleep(0.005)

    config = replace(app.config, listen=(ListenConfig(host="127.0.0.1", port=0),))
    server = AsyncServer(app, config)
    await server.start()
    url = f"ws://127.0.0.1:{server.addresses[0].port}/ws"

    def talk() -> None:
        with SyncClient(config=ClientConfig(trust_env=False)) as c:
            ws = c.websocket(url)
            ws.send_text("unread")
            ws.close(4001, "bye")

    await asyncio.to_thread(talk)
    await server.stop()
    del server
    gc.collect()
    await asyncio.sleep(0.1)
    session = kept[0]
    assert (await session.receive(5)).data == "unread"
    message = await session.receive(5)
    assert (message.type, message.close_code, message.reason) == (WSMsgType.CLOSE, 4001, "bye")
    with pytest.raises(WebSocketClosed):
        await session.send_text("late")
    await session.close()
    session.abort()
