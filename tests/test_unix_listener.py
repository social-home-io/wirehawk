"""Unix domain socket listeners: started and stopped on a running server, in both forms and execution modes."""

from __future__ import annotations

import asyncio
import base64
import errno
import gc
import http.client
import json
import os
import shutil
import socket
import stat
import tempfile
import threading
import time
from collections.abc import Callable, Coroutine, Iterator
from pathlib import Path
from typing import Any

import pytest
from wirehawk import BindError
from wirehawk.exceptions import ConnectionClosedError
from wirehawk.web import (
    Application,
    AsyncRequest,
    AsyncServer,
    ExecutionConfig,
    ExecutionMode,
    FileResponse,
    HTTP2Config,
    ListenConfig,
    Listener,
    ListenerKind,
    Response,
    Server,
    ServerConfig,
    ServerTimeouts,
    SyncRequest,
    SyncServer,
    UnixListenConfig,
    json_response,
)
from wirehawk.web.server import _RunningListener

pytestmark = pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="needs Unix domain sockets")

DEADLINE = 10.0
FORMS = [
    pytest.param((form, mode), id=f"{form.__name__}-{mode.name.lower()}")
    for form in (AsyncServer, SyncServer)
    for mode in (ExecutionMode.AUTO, ExecutionMode.THREADED)
]


class Running:
    """A server of either form behind one blocking interface, so every test covers both."""

    def __init__(self, form: type[Server], mode: ExecutionMode, **config: Any) -> None:
        self.mode = mode
        self.app = Application()
        #: Handlers on "/slow" wait for this.
        self.release = threading.Event()
        self.entered = threading.Event()
        self._routes()
        cfg = ServerConfig(
            listen=(ListenConfig(host="127.0.0.1", port=0),),
            execution=ExecutionConfig(mode=mode, io_threads=2, handler_threads=4),
            **config,
        )
        self._loop: asyncio.AbstractEventLoop | None = None
        self.server: Any = form(self.app, cfg)
        if form is AsyncServer:
            self._loop = asyncio.new_event_loop()
            self._thread = threading.Thread(target=self._loop.run_forever, daemon=True)
            self._thread.start()

    def _routes(self) -> None:
        app = self.app

        def who(request: AsyncRequest | SyncRequest) -> Response:
            listener = request.listener
            return json_response(
                {
                    "kind": listener.kind,
                    "kind_is_member": type(listener.kind) is ListenerKind,
                    "path": listener.path,
                    "index": next(
                        (i for i, known in enumerate(self.server.unix_listeners) if known is listener),
                        None,
                    ),
                    "remote": [request.remote_address.host, request.remote_address.port],
                    "client_ip": str(request.client_ip),
                    "version": request.http_version,
                }
            )

        if self.mode is ExecutionMode.THREADED:

            @app.get("/who")
            def who_sync(request: SyncRequest) -> Response:
                return who(request)

            @app.get("/slow")
            def slow_sync(request: SyncRequest) -> Response:
                self.entered.set()
                self.release.wait(DEADLINE)
                return Response(text="done")

            @app.websocket("/ws")
            def ws_sync(request: SyncRequest) -> None:
                ws = request.websocket()
                ws.send_text(str(request.listener))
                for _ in ws:
                    pass

        else:

            @app.get("/who")
            async def who_async(request: AsyncRequest) -> Response:
                return who(request)

            @app.get("/slow")
            async def slow_async(request: AsyncRequest) -> Response:
                self.entered.set()
                while not self.release.is_set():
                    await asyncio.sleep(0.01)
                return Response(text="done")

            @app.websocket("/ws")
            async def ws_async(request: AsyncRequest) -> None:
                ws = await request.websocket()
                await ws.send_text(str(request.listener))
                async for _ in ws:
                    pass

    def call(self, method: str, *args: Any, **kwargs: Any) -> Any:
        """``server.method(...)``: awaited on the server's loop for an AsyncServer."""
        result = getattr(self.server, method)(*args, **kwargs)
        if self._loop is None:
            return result
        assert asyncio.iscoroutine(result), f"AsyncServer.{method} must be awaited"
        return asyncio.run_coroutine_threadsafe(self._wrap(result), self._loop).result(DEADLINE)

    @staticmethod
    async def _wrap(coro: Coroutine[Any, Any, Any]) -> Any:
        return await coro

    def start_unix(self, path: str | Path, **kwargs: Any) -> Listener:
        listener = self.call("start_unix_listener", UnixListenConfig(path=path, **kwargs))
        assert isinstance(listener, Listener)
        return listener

    def stop_unix(self, listener: Listener, **kwargs: Any) -> None:
        self.call("stop_unix_listener", listener, **kwargs)

    @property
    def port(self) -> int:
        return int(self.server.addresses[0].port)

    def close(self) -> None:
        self.release.set()
        try:
            self.call("stop")
        finally:
            if self._loop is not None:
                self._loop.call_soon_threadsafe(self._loop.stop)
                self._thread.join(DEADLINE)
                self._loop.close()


@pytest.fixture(params=FORMS)
def running(request: pytest.FixtureRequest) -> Iterator[Callable[..., Running]]:
    form, mode = request.param
    made: list[Running] = []

    def make(**config: Any) -> Running:
        server = Running(form, mode, **config)
        made.append(server)
        server.call("start")
        return server

    yield make
    for server in made:
        server.close()


@pytest.fixture
def sock_dir() -> Iterator[Path]:
    """A short directory: a socket path has room for about 100 bytes only."""
    path = Path(tempfile.mkdtemp(prefix="wh-"))
    yield path
    shutil.rmtree(path, ignore_errors=True)


class UnixConnection(http.client.HTTPConnection):
    def __init__(self, path: str | Path, timeout: float = DEADLINE) -> None:
        super().__init__("localhost", timeout=timeout)
        self._path = str(path)

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self._path)


def get(conn: http.client.HTTPConnection, target: str = "/who", headers: dict[str, str] | None = None) -> Any:
    conn.request("GET", target, headers=headers or {})
    response = conn.getresponse()
    body = response.read()
    assert response.status == 200, (response.status, body)
    return json.loads(body) if target == "/who" else body


def unix_get(path: str | Path, target: str = "/who", headers: dict[str, str] | None = None) -> Any:
    conn = UnixConnection(path)
    try:
        return get(conn, target, headers)
    finally:
        conn.close()


def tcp_get(server: Running, target: str = "/who", headers: dict[str, str] | None = None) -> Any:
    conn = http.client.HTTPConnection("127.0.0.1", server.port, timeout=DEADLINE)
    try:
        return get(conn, target, headers)
    finally:
        conn.close()


def refused(path: str | Path) -> bool:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        try:
            s.connect(str(path))
        except (ConnectionRefusedError, FileNotFoundError):
            return True
    return False


def wait_until(check: Callable[[], bool]) -> None:
    deadline = time.monotonic() + DEADLINE
    while not check():
        assert time.monotonic() < deadline, "condition not met in time"
        time.sleep(0.01)


# ------------------------------------------------------------ serving and identity
def test_serves_tcp_and_unix_side_by_side(running: Callable[..., Running], sock_dir: Path) -> None:
    server = running()
    path = sock_dir / "api.sock"
    listener = server.start_unix(path)
    assert listener == Listener(kind=ListenerKind.UNIX, path=str(path))
    assert listener.kind is ListenerKind.UNIX
    assert str(listener) == f"unix:{path}"
    assert server.server.unix_listeners == (listener,)
    assert server.server.unix_listeners[0] is listener

    over_unix = unix_get(path)
    assert over_unix == {
        "kind": "unix",
        "kind_is_member": True,
        "path": str(path),
        "index": 0,
        "remote": ["::", 0],
        "client_ip": "::",
        "version": "HTTP/1.1",
    }
    over_tcp = tcp_get(server)
    assert over_tcp["kind"] == "ip"
    assert over_tcp["kind_is_member"] is True
    assert over_tcp["path"] is None
    assert over_tcp["index"] is None
    assert over_tcp["remote"][0] == "127.0.0.1"


def test_concurrent_requests_on_both_listeners(running: Callable[..., Running], sock_dir: Path) -> None:
    server = running()
    first, second = sock_dir / "a.sock", sock_dir / "b.sock"
    server.start_unix(first)
    server.start_unix(second)
    results: list[tuple[str, Any]] = []
    errors: list[BaseException] = []

    def work(name: str, fetch: Callable[[], Any]) -> None:
        try:
            for _ in range(20):
                results.append((name, fetch()))
        except BaseException as exc:
            errors.append(exc)

    threads = [
        threading.Thread(target=work, args=(name, fetch))
        for name, fetch in (
            ("a", lambda: unix_get(first)),
            ("b", lambda: unix_get(second)),
            ("tcp", lambda: tcp_get(server)),
        )
        for _ in range(3)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join(DEADLINE)
    assert not errors
    assert len(results) == 180
    for name, seen in results:
        assert (seen["kind"], seen["index"], seen["path"]) == {
            "a": ("unix", 0, str(first)),
            "b": ("unix", 1, str(second)),
            "tcp": ("ip", None, None),
        }[name]


@pytest.mark.parametrize(
    "headers",
    [
        {"X-Forwarded-For": "203.0.113.9", "X-Forwarded-Proto": "https", "X-Forwarded-Host": "evil.example"},
        {"Forwarded": "for=203.0.113.9;proto=https", "X-Real-IP": "203.0.113.9"},
        {"Host": "unix", "X-Listener": "unix", "Via": "1.1 unix"},
    ],
)
def test_headers_do_not_change_the_listener(
    running: Callable[..., Running], sock_dir: Path, headers: dict[str, str]
) -> None:
    server = running()
    path = sock_dir / "api.sock"
    server.start_unix(path)
    # Whatever a TCP client claims, it did not come in on the Unix socket.
    over_tcp = tcp_get(server, headers=headers)
    assert (over_tcp["kind"], over_tcp["path"], over_tcp["index"]) == ("ip", None, None)
    assert over_tcp["remote"][0] == "127.0.0.1"
    # And a Unix client stays one, with no address taken from its headers.
    over_unix = unix_get(path, headers=headers)
    assert (over_unix["kind"], over_unix["index"]) == ("unix", 0)
    assert over_unix["remote"] == ["::", 0]
    assert over_unix["client_ip"] == "::"


def test_trusted_proxy_on_the_unix_socket(running: Callable[..., Running], sock_dir: Path) -> None:
    """A reverse proxy on the socket is trusted like any other: by its address, which is ``::`` there."""
    server = running(trusted_proxies=["::/128"])
    path = sock_dir / "api.sock"
    server.start_unix(path)
    seen = unix_get(path, headers={"X-Forwarded-For": "203.0.113.9"})
    assert seen["client_ip"] == "203.0.113.9"
    assert (seen["kind"], seen["remote"]) == ("unix", ["::", 0])
    assert tcp_get(server, headers={"X-Forwarded-For": "203.0.113.9"})["client_ip"] == "127.0.0.1"


@pytest.mark.parametrize("mode", [ExecutionMode.AUTO, ExecutionMode.THREADED])
def test_networks_see_the_unspecified_address(sock_dir: Path, mode: ExecutionMode) -> None:
    """A Unix listener skips no check: ``networks`` refuses its requests unless the list has ``::/128``."""
    app = Application()

    def local(request: SyncRequest) -> Response:
        return Response(text=request.listener.kind)

    app.add_route("GET", "/loopback", local, networks=["127.0.0.0/8", "::1"])
    app.add_route("GET", "/socket", local, networks=["::/128"])
    server = SyncServer(app, ServerConfig(listen=(ListenConfig(port=0),), execution=ExecutionConfig(mode=mode)))
    server.start()
    try:
        path = sock_dir / "api.sock"
        server.start_unix_listener(UnixListenConfig(path=path))

        def status(conn: http.client.HTTPConnection, target: str) -> int:
            try:
                conn.request("GET", target)
                response = conn.getresponse()
                response.read()
                return response.status
            finally:
                conn.close()

        port = server.addresses[0].port
        assert status(UnixConnection(path), "/loopback") == 403
        assert status(UnixConnection(path), "/socket") == 200
        assert status(http.client.HTTPConnection("127.0.0.1", port, timeout=DEADLINE), "/loopback") == 200
        assert status(http.client.HTTPConnection("127.0.0.1", port, timeout=DEADLINE), "/socket") == 403
    finally:
        server.stop()


def test_keepalive_and_http2_prior_knowledge(running: Callable[..., Running], sock_dir: Path) -> None:
    server = running()
    path = sock_dir / "api.sock"
    server.start_unix(path)
    conn = UnixConnection(path)
    try:
        assert [get(conn)["kind"] for _ in range(3)] == ["unix"] * 3
    finally:
        conn.close()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(DEADLINE)
        s.connect(str(path))
        s.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + b"\x00\x00\x00\x04\x00\x00\x00\x00\x00")
        frame = s.recv(9)
        assert frame[3] == 4  # the server's SETTINGS


def test_http1_only_without_cleartext_http2(running: Callable[..., Running], sock_dir: Path) -> None:
    server = running(http2=HTTP2Config(cleartext=False))
    path = sock_dir / "api.sock"
    server.start_unix(path)
    assert unix_get(path)["kind"] == "unix"


def test_websocket_on_the_unix_socket_ends_with_its_listener(running: Callable[..., Running], sock_dir: Path) -> None:
    server = running()
    path = sock_dir / "api.sock"
    listener = server.start_unix(path)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(DEADLINE)
        s.connect(str(path))
        key = base64.b64encode(os.urandom(16)).decode()
        s.sendall(
            f"GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n".encode()
        )
        data = b""
        expected = f"unix:{path}".encode()
        while expected not in data:
            data += s.recv(4096)
        assert data.startswith(b"HTTP/1.1 101")
        # The session counts as the listener's connection: stopping the listener closes it (1001).
        started = time.monotonic()
        stopper = threading.Thread(target=server.stop_unix, args=(listener,), kwargs={"grace": 5})
        stopper.start()
        tail = b""
        while (at := tail.find(b"\x88")) < 0 or len(tail) < at + 4:  # the frame may arrive in pieces
            chunk = s.recv(4096)
            assert chunk, "connection ended without a close frame"
            tail += chunk
        assert int.from_bytes(tail[at + 2 : at + 4], "big") == 1001
        s.close()
        stopper.join(DEADLINE)
        assert not stopper.is_alive()
        assert time.monotonic() - started < 5
    assert tcp_get(server)["kind"] == "ip"


# ------------------------------------------------------------ permissions
def test_default_mode_is_owner_only(running: Callable[..., Running], sock_dir: Path) -> None:
    server = running()
    path = sock_dir / "api.sock"
    previous = os.umask(0)  # the mode is set, not left to the umask
    try:
        server.start_unix(path)
    finally:
        os.umask(previous)
    info = path.lstat()
    assert stat.S_ISSOCK(info.st_mode)
    assert stat.S_IMODE(info.st_mode) == 0o600


@pytest.mark.parametrize("mode", [0o600, 0o660, 0o666, 0o620])
def test_explicit_mode_whatever_the_umask(running: Callable[..., Running], sock_dir: Path, mode: int) -> None:
    server = running()
    path = sock_dir / "api.sock"
    previous = os.umask(0o077)
    try:
        server.start_unix(path, mode=mode)
    finally:
        os.umask(previous)
    assert stat.S_IMODE(path.lstat().st_mode) == mode
    assert unix_get(path)["kind"] == "unix"


def test_group_by_id_and_name(running: Callable[..., Running], sock_dir: Path) -> None:
    import grp

    server = running()
    gid = os.getgroups()[-1] if os.getgroups() else os.getgid()
    by_id, by_name = sock_dir / "id.sock", sock_dir / "name.sock"
    server.start_unix(by_id, mode=0o660, group=gid)
    assert by_id.lstat().st_gid == gid
    try:
        name = grp.getgrgid(gid).gr_name
    except KeyError:
        pytest.skip("the group has no name")
    server.start_unix(by_name, mode=0o660, group=name)
    assert by_name.lstat().st_gid == gid


def test_unknown_group(running: Callable[..., Running], sock_dir: Path) -> None:
    server = running()
    path = sock_dir / "api.sock"
    with pytest.raises(ValueError, match="no group 'wirehawk-no-such-group'"):
        server.start_unix(path, group="wirehawk-no-such-group")
    assert not path.exists()
    assert server.server.unix_listeners == ()


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0, reason="root may give a file to any group")
def test_group_the_process_is_not_in(running: Callable[..., Running], sock_dir: Path) -> None:
    server = running()
    path = sock_dir / "api.sock"
    foreign = next(g for g in range(1, 70000) if g != os.getgid() and g not in os.getgroups())
    with pytest.raises(BindError) as info:
        server.start_unix(path, group=foreign)
    assert info.value.errno == errno.EPERM
    assert f"chown {path}" in str(info.value.strerror)
    assert not path.exists()  # all or nothing: no socket left with the wrong group
    assert tcp_get(server)["kind"] == "ip"


@pytest.mark.parametrize(
    ("kwargs", "error", "match"),
    [
        ({"path": "relative.sock"}, ValueError, "absolute path"),
        ({"path": ""}, ValueError, "absolute path"),
        ({"path": "/tmp/a\0b"}, ValueError, "absolute path"),
        ({"path": b"/tmp/a.sock"}, TypeError, "str or a path object"),
        ({"path": "/tmp/a.sock", "mode": 0o1777}, ValueError, "permission bits"),
        ({"path": "/tmp/a.sock", "mode": -1}, ValueError, "permission bits"),
        ({"path": "/tmp/a.sock", "mode": True}, ValueError, "permission bits"),
        ({"path": "/tmp/a.sock", "mode": 0o444}, ValueError, "lets nobody connect"),
        ({"path": "/tmp/a.sock", "group": -1}, ValueError, "group name or id"),
        ({"path": "/tmp/a.sock", "group": ""}, ValueError, "must not be empty"),
        ({"path": "/tmp/a.sock", "group": True}, ValueError, "group name or id"),
        ({"path": "/tmp/a.sock", "group": 2**32 - 1}, ValueError, "group name or id"),  # (gid_t)-1: "keep it"
        ({"path": "/tmp/a.sock", "group": 7.0}, TypeError, "group must be a str, an int or None, not float"),
        ({"path": "/tmp/a.sock", "group": b"www"}, TypeError, "group must be a str, an int or None, not bytes"),
        ({"path": "/tmp/a.sock", "group": ("www",)}, TypeError, "group must be a str, an int or None, not tuple"),
        ({"path": "/tmp/a.sock", "backlog": 0}, ValueError, "backlog must be between 1 and 2147483647"),
        ({"path": "/tmp/a.sock", "backlog": -5}, ValueError, "backlog must be between 1 and 2147483647"),
        ({"path": "/tmp/a.sock", "backlog": 2**31}, ValueError, "backlog must be between 1 and 2147483647"),
        ({"path": "/tmp/a.sock", "backlog": 16.0}, TypeError, "backlog must be an int, not float"),
        ({"path": "/tmp/a.sock", "backlog": "16"}, TypeError, "backlog must be an int, not str"),
        ({"path": "/tmp/a.sock", "backlog": None}, TypeError, "backlog must be an int, not NoneType"),
        ({"path": "/tmp/a.sock", "backlog": True}, TypeError, "backlog must be an int, not bool"),
    ],
)
def test_config_checks(kwargs: dict[str, Any], error: type[Exception], match: str) -> None:
    with pytest.raises(error, match=match):
        UnixListenConfig(**kwargs)


def test_config_takes_a_path_object() -> None:
    config = UnixListenConfig(path=Path("/run/app/api.sock"))
    assert config.path == "/run/app/api.sock"
    assert (config.mode, config.group, config.backlog) == (0o600, None, 1024)
    assert config._group_id() is None
    assert UnixListenConfig(path="/x", group=7)._group_id() == 7
    assert UnixListenConfig(path="/x", group=0, backlog=1).group == 0
    assert UnixListenConfig(path="/x", group=2**32 - 2, backlog=2**31 - 1).backlog == 2**31 - 1


# ------------------------------------------------------------ lifecycle
def test_unix_listener_stops_alone(running: Callable[..., Running], sock_dir: Path) -> None:
    server = running()
    addresses = list(server.server.addresses)
    path = sock_dir / "api.sock"
    listener = server.start_unix(path)
    assert server.server.addresses == addresses  # the TCP listeners are not touched
    assert unix_get(path)["kind"] == "unix"

    server.stop_unix(listener)
    assert not path.exists()
    assert refused(path)
    assert server.server.unix_listeners == ()
    assert server.server.running
    assert tcp_get(server)["kind"] == "ip"
    server.stop_unix(listener)  # stopped already: nothing to do

    again = server.start_unix(path)
    assert again is not listener
    assert unix_get(path)["index"] == 0
    assert server.server.unix_listeners == (again,)


def test_stopping_one_listener_leaves_the_other(running: Callable[..., Running], sock_dir: Path) -> None:
    server = running()
    first, second = sock_dir / "a.sock", sock_dir / "b.sock"
    a = server.start_unix(first)
    b = server.start_unix(second)
    kept = UnixConnection(second)
    try:
        assert get(kept)["path"] == str(second)
        server.stop_unix(a)
        assert not first.exists()
        assert second.exists()
        assert server.server.unix_listeners == (b,)
        assert get(kept)["path"] == str(second)  # its open connections go on
        assert unix_get(second)["path"] == str(second)
    finally:
        kept.close()


def test_server_stop_closes_and_removes_the_socket(running: Callable[..., Running], sock_dir: Path) -> None:
    server = running()
    path = sock_dir / "api.sock"
    listener = server.start_unix(path)
    assert unix_get(path)["kind"] == "unix"
    server.call("stop")
    assert not path.exists()
    assert server.server.unix_listeners == ()
    server.stop_unix(listener)  # after the server stopped: nothing to do
    with pytest.raises(RuntimeError, match="server is not running"):
        server.start_unix(path)
    assert not path.exists()
    # The listeners belong to a run of the server: a restart begins without them.
    server.call("start")
    assert server.server.unix_listeners == ()
    assert refused(path)
    assert unix_get(server.start_unix(path).path or "")["kind"] == "unix"


def test_not_running(sock_dir: Path) -> None:
    path = sock_dir / "api.sock"
    sync_server = SyncServer(Application())
    with pytest.raises(RuntimeError, match="server is not running"):
        sync_server.start_unix_listener(UnixListenConfig(path=path))
    sync_server.stop_unix_listener(Listener(kind=ListenerKind.UNIX, path=str(path)))
    assert sync_server.unix_listeners == ()

    async def main() -> None:
        async_server = AsyncServer(Application())
        with pytest.raises(RuntimeError, match="server is not running"):
            await async_server.start_unix_listener(UnixListenConfig(path=path))
        await async_server.stop_unix_listener(Listener(kind=ListenerKind.UNIX, path=str(path)))

    asyncio.run(main())
    assert not path.exists()


def test_startup_hook_is_too_early(sock_dir: Path) -> None:
    app = Application()
    server = SyncServer(app, ServerConfig(listen=(ListenConfig(port=0),)))

    async def hook(_app: Application) -> None:
        server.start_unix_listener(UnixListenConfig(path=sock_dir / "api.sock"))

    app.on_startup.append(hook)
    with pytest.raises(RuntimeError, match="not from a startup hook"):
        server.start()
    assert not server.running


def test_wrong_argument(running: Callable[..., Running], sock_dir: Path) -> None:
    server = running()
    with pytest.raises(TypeError, match="takes a UnixListenConfig, not str"):
        server.call("start_unix_listener", str(sock_dir / "api.sock"))
    listener = server.start_unix(sock_dir / "api.sock")
    for grace in (-1, float("inf"), float("nan"), True, "1"):
        with pytest.raises(ValueError, match="grace must be a finite number"):
            server.stop_unix(listener, grace=grace)
    assert server.server.unix_listeners == (listener,)
    # An equal listener that is not this server's is not stopped in its place.
    server.stop_unix(Listener(kind=ListenerKind.UNIX, path=listener.path))
    assert server.server.unix_listeners == (listener,)


def test_unsupported_platform(running: Callable[..., Running], sock_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    server = running()
    monkeypatch.delattr(socket, "AF_UNIX")
    with pytest.raises(NotImplementedError, match="not available on this platform"):
        server.start_unix(sock_dir / "api.sock")
    monkeypatch.undo()
    assert server.server.unix_listeners == ()
    assert tcp_get(server)["kind"] == "ip"


def test_worker_processes_are_refused(running: Callable[..., Running], sock_dir: Path) -> None:
    server = running()
    server.server._supervisor = object()  # as in a worker process of WorkersConfig.processes > 1
    try:
        with pytest.raises(RuntimeError, match="one process"):
            server.start_unix(sock_dir / "api.sock")
    finally:
        server.server._supervisor = None
    assert not (sock_dir / "api.sock").exists()


# ------------------------------------------------------------ shutdown of one listener
def test_request_in_flight_finishes_within_the_grace(running: Callable[..., Running], sock_dir: Path) -> None:
    server = running()
    path = sock_dir / "api.sock"
    listener = server.start_unix(path)
    answer: list[bytes] = []
    client = threading.Thread(target=lambda: answer.append(unix_get(path, "/slow")))
    client.start()
    assert server.entered.wait(DEADLINE)

    stopper = threading.Thread(target=server.stop_unix, args=(listener,), kwargs={"grace": DEADLINE})
    stopper.start()
    wait_until(lambda: not path.exists())  # no new connections at once
    assert refused(path)
    assert stopper.is_alive()  # it waits for the request
    assert tcp_get(server)["kind"] == "ip"  # and the rest of the server goes on meanwhile
    server.release.set()
    client.join(DEADLINE)
    stopper.join(DEADLINE)
    assert answer == [b"done"]
    assert not stopper.is_alive()


def test_grace_over_closes_the_connection(running: Callable[..., Running], sock_dir: Path) -> None:
    server = running()
    path = sock_dir / "api.sock"
    listener = server.start_unix(path)
    tcp_slow = http.client.HTTPConnection("127.0.0.1", server.port, timeout=DEADLINE)
    conn = UnixConnection(path)
    try:
        conn.request("GET", "/slow")
        assert server.entered.wait(DEADLINE)
        server.entered.clear()
        tcp_slow.request("GET", "/slow")
        assert server.entered.wait(DEADLINE)
        started = time.monotonic()
        server.stop_unix(listener, grace=0.2)
        assert 0.15 < time.monotonic() - started < 5
        with pytest.raises((http.client.HTTPException, OSError)):
            conn.getresponse().read()
        # Only the listener's own connections were closed.
        server.release.set()
        response = tcp_slow.getresponse()
        assert (response.status, response.read()) == (200, b"done")
    finally:
        conn.close()
        tcp_slow.close()


def test_idle_connections_close_at_once(running: Callable[..., Running], sock_dir: Path) -> None:
    server = running(timeouts=ServerTimeouts(shutdown_grace=DEADLINE))
    path = sock_dir / "api.sock"
    listener = server.start_unix(path)
    idle = UnixConnection(path)
    tcp_idle = http.client.HTTPConnection("127.0.0.1", server.port, timeout=DEADLINE)
    try:
        assert get(idle)["kind"] == "unix"
        assert get(tcp_idle)["kind"] == "ip"
        started = time.monotonic()
        server.stop_unix(listener)  # the default grace: the server's shutdown_grace
        assert time.monotonic() - started < DEADLINE / 2
        assert idle.sock is not None
        assert idle.sock.recv(1) == b""
        assert get(tcp_idle)["kind"] == "ip"  # a kept-alive TCP connection is none of its business
    finally:
        idle.close()
        tcp_idle.close()


H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"


def closed_by_peer(sock: socket.socket, within: float) -> bool:
    """The server closed the connection: nothing more to read, in time."""
    sock.settimeout(within)
    try:
        return sock.recv(1) == b""
    except TimeoutError:
        return False
    except ConnectionError:
        return True


def test_connections_without_a_request_close_with_their_listener(
    running: Callable[..., Running], sock_dir: Path
) -> None:
    """With cleartext HTTP/2 (the default) the server first reads for the HTTP/2 preface.

    A peer that sent nothing or half a preface so far has no connection in the
    registry yet. It goes with its listener all the same, not when the
    request-header timeout is over.
    """
    server = running(timeouts=ServerTimeouts(request_header=60.0, shutdown_grace=DEADLINE))
    assert server.server.config.http2.cleartext
    path, other_path = sock_dir / "api.sock", sock_dir / "other.sock"
    listener = server.start_unix(path)
    server.start_unix(other_path)
    silent = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    half = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    other_silent = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    tcp_silent = socket.create_connection(("127.0.0.1", server.port), timeout=DEADLINE)
    try:
        silent.connect(str(path))
        half.connect(str(path))
        half.sendall(H2_PREFACE[:10])
        other_silent.connect(str(other_path))
        assert unix_get(path)["kind"] == "unix"  # accepted after them
        time.sleep(0.1)

        started = time.monotonic()
        server.stop_unix(listener)
        assert time.monotonic() - started < DEADLINE / 2  # not the grace: there is no request to wait for
        assert closed_by_peer(silent, 2.0)
        assert closed_by_peer(half, 2.0)
        # The other listeners keep theirs, and serve them.
        assert not closed_by_peer(other_silent, 0.3)
        assert not closed_by_peer(tcp_silent, 0.1)
        for sock, kind in ((other_silent, "unix"), (tcp_silent, "ip")):
            sock.settimeout(DEADLINE)
            sock.sendall(b"GET /who HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            answer = b""
            while chunk := sock.recv(4096):
                answer += chunk
            assert answer.startswith(b"HTTP/1.1 200 ")
            assert json.loads(answer.partition(b"\r\n\r\n")[2])["kind"] == kind

        # stop() does the same for the Unix listeners that are left.
        waiting = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            waiting.connect(str(other_path))
            assert unix_get(other_path)["kind"] == "unix"
            server.call("stop")
            assert closed_by_peer(waiting, 2.0)
        finally:
            waiting.close()
    finally:
        for sock in (silent, half, other_silent, tcp_silent):
            sock.close()


def test_handler_stops_its_own_listener(sock_dir: Path) -> None:
    """Allowed, but the handler waits for its own request: it gets the grace, then loses the connection."""
    app = Application()
    path = sock_dir / "api.sock"
    state: dict[str, Any] = {}

    @app.get("/stop")
    async def stop(request: AsyncRequest) -> Response:
        started = time.monotonic()
        await state["server"].stop_unix_listener(request.listener, grace=0.2)
        state["waited"] = time.monotonic() - started
        return Response(text="late")

    async def main() -> None:
        server = state["server"] = AsyncServer(app, ServerConfig(listen=(ListenConfig(port=0),)))
        await server.start()
        try:
            await server.start_unix_listener(UnixListenConfig(path=path))

            def ask() -> None:
                conn = UnixConnection(path)
                try:
                    conn.request("GET", "/stop")
                    with pytest.raises((http.client.HTTPException, OSError)):
                        conn.getresponse().read()
                finally:
                    conn.close()

            await asyncio.to_thread(ask)
            assert server.unix_listeners == ()
            assert not path.exists()
        finally:
            await server.stop()

    asyncio.run(main())
    assert 0.15 < state["waited"] < 5


async def test_cancelled_start_undoes_listener(sock_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    server = AsyncServer(Application(), ServerConfig(listen=(ListenConfig(port=0),)))
    await server.start()
    loop_thread = threading.get_ident()
    entered = asyncio.Event()
    loop = asyncio.get_running_loop()
    release = threading.Event()
    path = sock_dir / "cancel.sock"

    def lookup(config: UnixListenConfig) -> None:
        loop.call_soon_threadsafe(entered.set)
        assert threading.get_ident() != loop_thread
        assert release.wait(DEADLINE)

    monkeypatch.setattr(UnixListenConfig, "_group_id", lookup)
    task = asyncio.create_task(server.start_unix_listener(UnixListenConfig(path=path, group="proxy")))
    try:
        await asyncio.wait_for(entered.wait(), DEADLINE)
        task.cancel()
        release.set()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert not path.exists()
        assert server.unix_listeners == ()
    finally:
        release.set()
        await server.stop()


async def test_cancelled_stop_still_finishes(sock_dir: Path) -> None:
    app = Application()
    entered = asyncio.Event()
    release = asyncio.Event()

    @app.get("/slow")
    async def slow(request: AsyncRequest) -> Response:
        entered.set()
        await release.wait()
        return Response(text="done")

    server = AsyncServer(app, ServerConfig(listen=(ListenConfig(port=0),)))
    await server.start()
    try:
        path = sock_dir / "api.sock"
        listener = await server.start_unix_listener(UnixListenConfig(path=path))
        conn = UnixConnection(path)
        await asyncio.to_thread(conn.request, "GET", "/slow")
        # Sending the request does not mean the server has dispatched it yet.
        await asyncio.wait_for(entered.wait(), DEADLINE)
        task = asyncio.ensure_future(server.stop_unix_listener(listener, grace=0.3))
        await asyncio.to_thread(wait_until, lambda: not server.unix_listeners)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        # The cancelled caller was held until the listener was closed for good.
        assert not path.exists()
        assert server.unix_listeners == ()
        with pytest.raises((http.client.HTTPException, OSError)):
            await asyncio.to_thread(lambda: conn.getresponse().read())
        conn.close()
    finally:
        release.set()
        await server.stop()


# ------------------------------------------------------------ the path: failures, ownership, cleanup
def test_a_file_that_is_no_socket_is_never_replaced(running: Callable[..., Running], sock_dir: Path) -> None:
    server = running()
    path = sock_dir / "api.sock"
    path.write_text("precious")
    with pytest.raises(BindError) as info:
        server.start_unix(path)
    assert info.value.errno == errno.EEXIST
    assert info.value.strerror == f"bind {path}: the path exists and is not a socket"
    assert path.read_text() == "precious"
    assert server.server.unix_listeners == ()
    assert tcp_get(server)["kind"] == "ip"  # a failed listener leaves the server as it was

    directory = sock_dir / "dir.sock"
    directory.mkdir()
    with pytest.raises(BindError) as info:
        server.start_unix(directory)
    assert info.value.errno == errno.EEXIST
    assert directory.is_dir()

    link = sock_dir / "link.sock"
    path.chmod(0o640)
    link.symlink_to(path)
    with pytest.raises(BindError) as info:
        server.start_unix(link)
    assert info.value.errno == errno.EEXIST
    assert link.is_symlink()
    assert stat.S_IMODE(path.stat().st_mode) == 0o640
    assert path.read_text() == "precious"


def test_a_socket_in_use_is_not_taken_over(running: Callable[..., Running], sock_dir: Path) -> None:
    server = running()
    path = sock_dir / "api.sock"
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as other:
        other.bind(str(path))
        other.listen()
        before = path.lstat().st_ino
        with pytest.raises(BindError) as info:
            server.start_unix(path)
        assert info.value.errno == errno.EADDRINUSE
        assert info.value.strerror == f"bind {path}: another process listens on the socket"
        assert path.lstat().st_ino == before
        # The other listener still gets its connections.
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.connect(str(path))
            other.settimeout(DEADLINE)
            other.accept()[0].close()
    assert server.server.unix_listeners == ()


def test_a_stale_socket_is_replaced(running: Callable[..., Running], sock_dir: Path) -> None:
    server = running()
    path = sock_dir / "api.sock"
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as dead:
        dead.bind(str(path))  # what a crashed process leaves behind: the file, and nobody listening
    assert stat.S_ISSOCK(path.lstat().st_mode)
    server.start_unix(path)
    assert unix_get(path)["kind"] == "unix"


def test_same_path_twice(running: Callable[..., Running], sock_dir: Path) -> None:
    server = running()
    path = sock_dir / "api.sock"
    listener = server.start_unix(path)
    with pytest.raises(BindError) as info:
        server.start_unix(path)
    assert info.value.errno == errno.EADDRINUSE
    assert server.server.unix_listeners == (listener,)
    assert unix_get(path)["index"] == 0  # the first one is unharmed


def test_missing_directory_and_long_path(running: Callable[..., Running], sock_dir: Path) -> None:
    server = running()
    with pytest.raises(BindError) as info:
        server.start_unix(sock_dir / "missing" / "api.sock")
    assert info.value.errno == errno.ENOENT
    assert isinstance(info.value, OSError)
    long_path = sock_dir / ("x" * 120)
    with pytest.raises(ValueError, match="Unix socket path is longer than"):
        server.start_unix(long_path)
    assert not long_path.exists()
    assert server.server.unix_listeners == ()
    assert tcp_get(server)["kind"] == "ip"


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0, reason="root writes everywhere")
def test_directory_without_permission(running: Callable[..., Running], sock_dir: Path) -> None:
    server = running()
    locked = sock_dir / "locked"
    locked.mkdir(mode=0o500)
    try:
        with pytest.raises(BindError) as info:
            server.start_unix(locked / "api.sock")
        assert info.value.errno == errno.EACCES
    finally:
        locked.chmod(0o700)


def test_stop_removes_only_its_own_file(running: Callable[..., Running], sock_dir: Path) -> None:
    server = running()
    path = sock_dir / "api.sock"
    listener = server.start_unix(path)
    # Somebody replaced the file while the listener ran (a newer instance, an operator).
    path.unlink()
    path.write_text("not ours")
    server.stop_unix(listener)
    assert path.read_text() == "not ours"

    second = server.start_unix(sock_dir / "b.sock")
    assert second.path is not None
    os.unlink(second.path)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as other:
        other.bind(second.path)  # another socket at the path: not the one this listener made
        server.call("stop")
        assert stat.S_ISSOCK(os.lstat(second.path).st_mode)


def test_file_already_gone_at_stop(running: Callable[..., Running], sock_dir: Path) -> None:
    server = running()
    path = sock_dir / "api.sock"
    listener = server.start_unix(path)
    path.unlink()
    server.stop_unix(listener)
    assert server.server.unix_listeners == ()
    assert tcp_get(server)["kind"] == "ip"


def test_dropped_server_removes_the_socket(sock_dir: Path) -> None:
    """Without stop(): the socket file still goes with the server."""
    path = sock_dir / "api.sock"
    server = SyncServer(Application(), ServerConfig(listen=(ListenConfig(port=0),)))
    server.start()
    server.start_unix_listener(UnixListenConfig(path=path))
    assert path.exists()
    native = server._native
    server._native = server._loop_run = None  # as if the server object were abandoned
    server._dispatcher = None
    del native
    gc.collect()
    wait_until(lambda: not path.exists())


# ------------------------------------------------------------ the identity of a listener, as long as a request has it
class Kept:
    """A handler on "/keep" that hands its requests to the test, which asks them later."""

    def __init__(self, server: Running) -> None:
        self.requests: list[AsyncRequest | SyncRequest] = []
        #: ``request.listener`` as the handler saw it, or the error it got.
        self.seen: list[Listener | BaseException] = []
        self.read_in_handler = True

        def keep(request: AsyncRequest | SyncRequest) -> Response:
            self.requests.append(request)
            if self.read_in_handler:
                try:
                    self.seen.append(request.listener)
                except Exception as e:
                    self.seen.append(e)
            return Response(text="kept")

        if server.mode is ExecutionMode.THREADED:

            @server.app.get("/keep")
            def keep_sync(request: SyncRequest) -> Response:
                return keep(request)

        else:

            @server.app.get("/keep")
            async def keep_async(request: AsyncRequest) -> Response:
                return keep(request)


@pytest.fixture
def kept(request: pytest.FixtureRequest) -> Iterator[Callable[..., tuple[Running, Kept]]]:
    """Like ``running``, with a "/keep" route (routes are fixed once the server started)."""
    form, mode = request.param
    made: list[Running] = []

    def make(**config: Any) -> tuple[Running, Kept]:
        server = Running(form, mode, **config)
        made.append(server)
        keeper = Kept(server)
        server.call("start")
        return server, keeper

    yield make
    for server in made:
        server.close()


@pytest.mark.parametrize("kept", FORMS, indirect=True)
def test_a_request_keeps_its_listener_after_a_restart(
    kept: Callable[..., tuple[Running, Kept]], sock_dir: Path
) -> None:
    """A request that asks late gets the listener that accepted it, not one a restarted server made since."""
    server, keeper = kept()
    keeper.read_in_handler = False
    old = server.start_unix(sock_dir / "old.sock")
    assert unix_get(sock_dir / "old.sock", "/keep") == b"kept"
    assert tcp_get(server, "/keep") == b"kept"
    server.call("stop")
    assert server.server.unix_listeners == ()

    server.call("start")
    new = server.start_unix(sock_dir / "new.sock")
    assert unix_get(sock_dir / "new.sock", "/keep") == b"kept"
    assert tcp_get(server, "/keep") == b"kept"
    server.stop_unix(new)
    # The first read of each: long after the answer, and for the first two after their server is gone.
    by_unix_old, by_tcp_old, by_unix_new, by_tcp_new = (request.listener for request in keeper.requests)
    assert by_unix_old is old
    assert by_unix_old.path == str(sock_dir / "old.sock")
    assert by_unix_new is new
    assert by_tcp_old is by_tcp_new
    assert by_tcp_old.kind is ListenerKind.IP
    assert keeper.requests[0].listener is old  # and the same on every read


@pytest.mark.parametrize("kept", FORMS, indirect=True)
def test_a_request_before_the_listener_is_returned(kept: Callable[..., tuple[Running, Kept]], sock_dir: Path) -> None:
    """A client may connect as soon as the socket listens, before start_unix_listener() has returned."""
    server, keeper = kept()
    real = server.server._native
    answers: list[bytes] = []

    class Early:
        def listen_unix(self, path: str, *args: Any) -> int:
            native_id: int = real.listen_unix(path, *args)
            # Even AsyncServer binds on a worker so the request can finish before this call returns.
            answers.append(unix_get(path, "/keep"))
            return native_id

        def __getattr__(self, name: str) -> Any:
            return getattr(real, name)

    server.server._native = Early()
    try:
        listener = server.start_unix(sock_dir / "early.sock")
    finally:
        server.server._native = real
    assert answers == [b"kept"]
    assert keeper.seen == [listener]
    assert keeper.seen[0] is listener
    assert keeper.requests[0].listener is listener
    assert server.server.unix_listeners == (listener,)
    assert unix_get(sock_dir / "early.sock")["index"] == 0


def _listeners_alive(sock_dir: Path) -> int:
    """How many Unix listeners with a socket in ``sock_dir`` something still refers to."""
    gc.collect()
    return sum(
        1 for item in gc.get_objects() if type(item) is Listener and str(item.path).startswith(f"{sock_dir}{os.sep}")
    )


def test_stopped_listeners_are_released(running: Callable[..., Running], sock_dir: Path) -> None:
    """Nothing keeps a listener once it stopped and its requests are gone, however many come and go."""
    server = running()
    for number in range(20):
        listener = server.start_unix(sock_dir / f"{number}.sock")
        who = unix_get(sock_dir / f"{number}.sock")
        assert (who["path"], who["index"]) == (listener.path, 0)
        server.stop_unix(listener)
    assert _listeners_alive(sock_dir) >= 1
    del listener
    # The connections' last references go on the I/O threads.
    wait_until(lambda: _listeners_alive(sock_dir) == 0)
    assert not hasattr(server.app, "_listeners")


@pytest.mark.parametrize("kept", FORMS, indirect=True)
def test_a_kept_request_keeps_its_listener_alive(kept: Callable[..., tuple[Running, Kept]], sock_dir: Path) -> None:
    """...and a request that somebody still holds is reason enough to keep its listener."""
    server, keeper = kept()
    keeper.read_in_handler = False
    listener = server.start_unix(sock_dir / "api.sock")
    assert unix_get(sock_dir / "api.sock", "/keep") == b"kept"
    server.stop_unix(listener)
    path = listener.path
    del listener
    time.sleep(0.2)
    assert _listeners_alive(sock_dir) == 1
    assert keeper.requests[0].listener.path == path
    assert keeper.requests[0].listener is keeper.requests[0].listener
    keeper.requests.clear()
    wait_until(lambda: _listeners_alive(sock_dir) == 0)


# ------------------------------------------------------------ a stop() of the server at the same moment
class _StoppedNative:
    """The native server as a ``stop()`` leaves it for a call that came too late."""

    def listen_unix(self, *args: Any) -> int:
        raise ConnectionClosedError("the server is stopped")


def test_server_stopped_while_the_listener_starts(sock_dir: Path) -> None:
    server = SyncServer(Application(), ServerConfig(listen=(ListenConfig(port=0),)))
    server.start()
    real = server._native
    try:
        server._native = _StoppedNative()  # type: ignore[assignment]
        with pytest.raises(RuntimeError, match="server is not running"):
            server.start_unix_listener(UnixListenConfig(path=sock_dir / "api.sock"))
        assert server.unix_listeners == ()
    finally:
        server._native = real
        server.stop()


def test_server_stopped_right_after_the_listener_started(sock_dir: Path) -> None:
    """The stop closed the socket already: the listener is not reported as running."""
    server = SyncServer(Application(), ServerConfig(listen=(ListenConfig(port=0),)))
    server.start()
    real = server._native
    assert real is not None

    class Racing:
        def listen_unix(self, *args: Any) -> int:
            native_id = real.listen_unix(*args)
            server._native = None  # what stop() does first
            server._forget_listeners()
            return native_id

    try:
        server._native = Racing()  # type: ignore[assignment]
        with pytest.raises(RuntimeError, match="server is not running"):
            server.start_unix_listener(UnixListenConfig(path=sock_dir / "api.sock"))
        assert server.unix_listeners == ()
    finally:
        server._native = real
        server.stop()
    assert not (sock_dir / "api.sock").exists()


def test_server_restarted_while_the_listener_starts(sock_dir: Path) -> None:
    """The next native server numbers its listeners from 1 again: a late start must not take the place of one."""
    server = SyncServer(Application(), ServerConfig(listen=(ListenConfig(port=0),)))
    server.start()
    real = server._native
    assert real is not None
    restarted_with = Listener(kind=ListenerKind.UNIX, path=str(sock_dir / "new.sock"))

    class Restarting:
        def listen_unix(self, *args: Any) -> int:
            native_id: int = real.listen_unix(*args)
            # A stop() and a start(), and a listener of the new server that got the same number.
            server._forget_listeners()
            server._native = real
            server._listeners[id(restarted_with)] = _RunningListener(restarted_with, native_id)
            return native_id

    try:
        server._native = Restarting()  # type: ignore[assignment]
        with pytest.raises(RuntimeError, match="server is not running"):
            server.start_unix_listener(UnixListenConfig(path=sock_dir / "api.sock"))
        assert server.unix_listeners == (restarted_with,)
    finally:
        server._native = real
        server._forget_listeners()
        server.stop()


@pytest.mark.parametrize("mode", [ExecutionMode.AUTO, ExecutionMode.THREADED])
def test_file_response_over_the_unix_socket(sock_dir: Path, mode: ExecutionMode) -> None:
    """Files go out the direct way (sendfile) on a Unix socket as on TCP."""
    data = os.urandom(3 * 1024 * 1024 + 17)
    source = sock_dir / "blob.bin"
    source.write_bytes(data)
    app = Application()

    def blob(request: SyncRequest) -> FileResponse:
        return FileResponse(source)

    app.add_route("GET", "/blob", blob)
    server = SyncServer(app, ServerConfig(listen=(ListenConfig(port=0),), execution=ExecutionConfig(mode=mode)))
    server.start()
    try:
        path = sock_dir / "api.sock"
        server.start_unix_listener(UnixListenConfig(path=path))
        conn = UnixConnection(path)
        try:
            for _ in range(2):  # the connection stays usable after a file
                conn.request("GET", "/blob")
                response = conn.getresponse()
                assert response.status == 200
                assert response.read() == data
        finally:
            conn.close()
    finally:
        server.stop()


async def test_servers_sharing_an_application_keep_their_own_listeners(sock_dir: Path) -> None:
    app = Application()
    seen: list[Listener] = []

    @app.get("/listener")
    async def remember(request: AsyncRequest) -> Response:
        seen.append(request.listener)
        return Response(text="ok")

    config = ServerConfig(listen=(ListenConfig(port=0),))
    first, second = AsyncServer(app, config), AsyncServer(app, config)
    await first.start()
    try:
        await second.start()
        try:
            left = await first.start_unix_listener(UnixListenConfig(path=sock_dir / "left.sock"))
            right = await second.start_unix_listener(UnixListenConfig(path=sock_dir / "right.sock"))
            for name in ("left.sock", "right.sock"):
                assert await asyncio.to_thread(unix_get, sock_dir / name, "/listener") == b"ok"
            assert seen[0] is left
            assert seen[1] is right
        finally:
            await second.stop()
    finally:
        await first.stop()
