"""``ClientConfig.unix_path``: every connection of a client goes to one Unix domain socket.

Each test runs with :class:`SyncClient` and with :class:`AsyncClient`, behind one blocking interface.
"""

from __future__ import annotations

import asyncio
import contextlib
import gc
import hashlib
import os
import shutil
import socket
import ssl
import sys
import tempfile
import threading
import time
import uuid
from collections.abc import AsyncIterator, Callable, Iterator
from pathlib import Path
from typing import Any

import h2.config
import h2.connection
import h2.events
import pytest
from test_proxy_response import FORMS as PROXY_FORMS
from test_proxy_response import proxied
from wirehawk import (
    ConnectError,
    ConnectionPool,
    ConnectTimeout,
    InvalidRequestError,
    PayloadTooLargeError,
    PoolTimeout,
    ReadTimeout,
    TLSError,
    WriteTimeout,
    _core,
)
from wirehawk.client import (
    AsyncClient,
    BasicAuth,
    ClientConfig,
    HTTPVersion,
    Limits,
    NativeResolver,
    ProxyConfig,
    RetryConfig,
    SyncClient,
    Timeout,
    public_address_only,
)
from wirehawk.http import Address
from wirehawk.web import (
    Application,
    AsyncRequest,
    AsyncStreamResponse,
    Response,
    StreamResponse,
    UnixListenConfig,
    json_response,
)

pytestmark = pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="needs Unix domain sockets")

DEADLINE = 8.0
MIB = 1024 * 1024
LINUX = sys.platform == "linux"
#: Everything here asks for this URL: where it goes is the client's business.
HOST = "service.internal"
URL = f"http://{HOST}"


@pytest.fixture(params=["sync", "async"])
def form(request: pytest.FixtureRequest) -> str:
    return str(request.param)


@pytest.fixture
def sock_dir() -> Iterator[Path]:
    """A short directory: a socket path has room for about 100 bytes only."""
    path = Path(tempfile.mkdtemp(prefix="wh-"))
    yield path
    shutil.rmtree(path, ignore_errors=True)


def wait_until(check: Callable[[], bool], what: str = "condition") -> None:
    deadline = time.monotonic() + DEADLINE
    while not check():
        assert time.monotonic() < deadline, f"{what} not met in time"
        time.sleep(0.01)


def pattern(n: int) -> bytes:
    return hashlib.shake_128(b"unix").digest(MIB) * (n // MIB)


# ------------------------------------------------------------------ both client forms
class Caller:
    """A client of either form behind one blocking interface, so every test covers both."""

    def __init__(self, form: str, config: ClientConfig | None = None, **options: Any) -> None:
        self.form = form
        if config is None:
            options.setdefault("trust_env", False)
        self._loop: asyncio.AbstractEventLoop | None = None
        if form == "sync":
            self.client: Any = SyncClient(config, **options)
            return
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._loop.run_forever, daemon=True)
        self._thread.start()
        try:
            self.client = self.run(self._make(config, options))
        except BaseException:
            self._stop_loop()
            raise

    @staticmethod
    async def _make(config: ClientConfig | None, options: dict[str, Any]) -> AsyncClient:
        return AsyncClient(config, **options)

    def run(self, coro: Any, timeout: float = DEADLINE) -> Any:
        assert self._loop is not None
        return asyncio.run_coroutine_threadsafe(coro, self._loop).result(timeout)

    def start(self, coro: Any) -> Any:
        """A task on the client's loop, for the tests that cancel one."""
        assert self._loop is not None
        return asyncio.run_coroutine_threadsafe(coro, self._loop)

    def request(self, method: str, url: str, **kwargs: Any) -> Any:
        if self.form == "sync":
            return self.client.request(method, url, **kwargs)
        return self.run(self.client.request(method, url, **kwargs))

    def get(self, url: str, **kwargs: Any) -> Any:
        return self.request("GET", url, **kwargs)

    def download(self, url: str) -> tuple[int, str, int]:
        """A streamed response: its size, its hash and the number of chunks."""
        digest, size, chunks = hashlib.sha256(), 0, 0
        if self.form == "sync":
            with self.client.stream("GET", url) as response:
                assert response.status_code == 200
                for chunk in response.iter_bytes():
                    digest.update(chunk)
                    size, chunks = size + len(chunk), chunks + 1
            return size, digest.hexdigest(), chunks

        async def read() -> None:
            nonlocal size, chunks
            async with self.client.stream("GET", url) as response:
                assert response.status_code == 200
                async for chunk in response.iter_bytes():
                    digest.update(chunk)
                    size, chunks = size + len(chunk), chunks + 1

        self.run(read())
        return size, digest.hexdigest(), chunks

    def upload(self, url: str, parts: list[bytes]) -> Any:
        """A body of unknown length, produced part by part."""
        if self.form == "sync":
            return self.client.post(url, content=iter(parts))

        async def produce() -> AsyncIterator[bytes]:
            for part in parts:
                yield part
                await asyncio.sleep(0)

        return self.run(self.client.post(url, content=produce()))

    def websocket(self, url: str, messages: list[str], **kwargs: Any) -> list[str]:
        """What the server says first, then its answer to each message."""
        if self.form == "sync":
            with self.client.websocket(url, **kwargs) as ws:
                heard = [ws.receive_text(DEADLINE)]
                for message in messages:
                    ws.send_text(message)
                    heard.append(ws.receive_text(DEADLINE))
            return heard

        async def talk() -> list[str]:
            async with await self.client.websocket(url, **kwargs) as ws:
                heard = [await ws.receive_text(DEADLINE)]
                for message in messages:
                    await ws.send_text(message)
                    heard.append(await ws.receive_text(DEADLINE))
            return heard

        return list(self.run(talk()))

    def _stop_loop(self) -> None:
        assert self._loop is not None
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join(DEADLINE)
        self._loop.close()

    def close(self) -> None:
        if self.form == "sync":
            self.client.close()
            return
        try:
            self.run(self.client.close())
        finally:
            self._stop_loop()


@pytest.fixture
def caller(form: str) -> Iterator[Callable[..., Caller]]:
    made: list[Caller] = []

    def make(config: ClientConfig | None = None, **options: Any) -> Caller:
        made.append(Caller(form, config, **options))
        return made[-1]

    yield make
    for one in made:
        one.close()


# ------------------------------------------------------------------ servers
class Service:
    """A wirehawk application; ``/who`` tells which listener a request came in on."""

    def __init__(self) -> None:
        self.release = threading.Event()
        self.entered = threading.Event()
        self.app = self._app()

    def _app(self) -> Application:
        app = Application()

        @app.route("*", "/who")
        async def who(request: AsyncRequest) -> Response:
            return json_response(
                {
                    "listener": str(request.listener),
                    "host": request.headers.get("host"),
                    "version": request.http_version,
                    "authorization": request.headers.get("authorization"),
                    "cookie": request.headers.get("cookie"),
                    "method": request.method,
                    "target": request.path_qs,
                    "scheme": request.scheme,
                }
            )

        @app.post("/hash")
        async def digest(request: AsyncRequest) -> Response:
            h, n = hashlib.sha256(), 0
            async for chunk in request.iter_chunks():
                h.update(chunk)
                n += len(chunk)
            return Response(text=f"{n} {h.hexdigest()}")

        @app.get("/big")
        async def big(request: AsyncRequest) -> StreamResponse:
            resp = AsyncStreamResponse()
            await resp.prepare(request)
            data = pattern(MIB)
            for _ in range(int(request.query["mib"])):
                await resp.write(data)
            await resp.write_eof()
            return resp

        @app.route("*", "/redirect")
        async def redirect(request: AsyncRequest) -> Response:
            return Response(status=int(request.query.get("status", "302")), headers={"Location": request.query["to"]})

        @app.get("/login")
        async def login(request: AsyncRequest) -> Response:
            return Response(text="in", headers={"Set-Cookie": "sid=abc; Path=/"})

        @app.get("/slow")
        async def slow(request: AsyncRequest) -> Response:
            self.entered.set()
            while not self.release.is_set():
                await asyncio.sleep(0.01)
            return Response(text="done")

        @app.websocket("/ws")
        async def ws(request: AsyncRequest) -> None:
            ws = await request.websocket()
            await ws.send_text(str(request.listener))
            async for message in ws:
                await ws.send_text(f"echo {message.data}")

        return app


class Running:
    def __init__(self, service: Service, srv: Any, sock_dir: Path) -> None:
        self.service = service
        self.srv = srv
        self.dir = sock_dir
        self.tcp = srv.url()

    def listen(self, name: str = "api.sock") -> str:
        path = str(self.dir / name)
        self.srv.server.start_unix_listener(UnixListenConfig(path=path))
        return path


@pytest.fixture
def service(serve: Any, sock_dir: Path) -> Iterator[Running]:
    service = Service()
    with serve(service.app) as srv:
        yield Running(service, srv, sock_dir)
        service.release.set()


def answer(body: bytes | str = b"ok", status: str = "200 OK", headers: str = "") -> bytes:
    data = body.encode() if isinstance(body, str) else body
    return f"HTTP/1.1 {status}\r\nContent-Length: {len(data)}\r\n{headers}\r\n".encode() + data


class RawServer:
    """A listening Unix socket and a thread per connection, for what a real server would not do."""

    def __init__(
        self,
        path: str,
        reply: Callable[[str, str, dict[str, str]], bytes | None] | None = None,
        *,
        tls: ssl.SSLContext | None = None,
        requests_per_connection: int = 1_000_000,
        handler: Callable[[Any], None] | None = None,
    ) -> None:
        self.path = path
        self.reply = reply or (lambda method, target, headers: answer(f"{method} {target} {headers.get('host')}"))
        self.tls = tls
        self.requests_per_connection = requests_per_connection
        self.handler = handler  # in place of HTTP/1.1
        self.accepted = 0
        self.requests: list[tuple[str, str, dict[str, str]]] = []
        self._conns: list[socket.socket] = []
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock.bind(path)
        self._sock.listen(64)
        self._sock.settimeout(0.02)  # close() in another thread does not end an accept()
        self._closed = False
        self._thread = threading.Thread(target=self._accept, daemon=True)
        self._thread.start()

    def _accept(self) -> None:
        while not self._closed:
            try:
                conn, _ = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            conn.settimeout(None)
            self.accepted += 1
            self._conns.append(conn)
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn: socket.socket) -> None:
        with contextlib.suppress(OSError), conn:
            if self.tls is not None:
                conn = self.tls.wrap_socket(conn, server_side=True)
            if self.handler is not None:
                self.handler(conn)
                return
            buf = b""
            for _ in range(self.requests_per_connection):
                while b"\r\n\r\n" not in buf:
                    part = conn.recv(65536)
                    if not part:
                        return
                    buf += part
                head, _, buf = buf.partition(b"\r\n\r\n")
                lines = head.decode("latin-1").split("\r\n")
                method, target, _ = lines[0].split(" ")
                headers = {k.lower(): v.strip() for k, v in (line.split(":", 1) for line in lines[1:])}
                self.requests.append((method, target, headers))
                out = self.reply(method, target, headers)
                if out is None:
                    return
                conn.sendall(out)

    def close(self, *, unlink: bool = True) -> None:
        if self._closed:
            return
        self._closed = True
        self._thread.join(DEADLINE)
        self._sock.close()
        # shutdown() wakes the thread that reads; close() alone would not.
        for conn in self._conns:
            with contextlib.suppress(OSError):
                conn.shutdown(socket.SHUT_RDWR)
        if unlink and not self.path.startswith("\0"):
            with contextlib.suppress(FileNotFoundError):
                os.unlink(self.path)


@pytest.fixture
def raw(sock_dir: Path) -> Iterator[Callable[..., RawServer]]:
    made: list[RawServer] = []

    def make(name: str = "raw.sock", *args: Any, **kwargs: Any) -> RawServer:
        path = name if name.startswith("\0") else str(sock_dir / name)
        made.append(RawServer(path, *args, **kwargs))
        return made[-1]

    yield make
    for one in made:
        one.close()


def open_fds() -> int:
    return len(os.listdir("/proc/self/fd" if LINUX else "/dev/fd"))


# ------------------------------------------------------------------ requests
@pytest.mark.parametrize("as_path", [False, True], ids=["str", "pathlike"])
def test_requests_go_to_the_socket_and_the_url_names_the_host(caller, service, as_path):
    path = service.listen()
    client = caller(unix_path=Path(path) if as_path else path)
    assert client.client.config.unix_path == path
    assert type(client.client.config.unix_path) is str

    response = client.get(f"{URL}/who?x=1")
    assert response.status_code == 200
    assert response.json() == {
        "listener": f"unix:{path}",
        "host": HOST,
        "version": "HTTP/1.1",
        "authorization": None,
        "cookie": None,
        "method": "GET",
        "target": "/who?x=1",
        "scheme": "http",
    }
    assert str(response.url) == f"{URL}/who?x=1"
    assert response.http_version == "HTTP/1.1"
    # What stands for a Unix peer wherever an address is expected, as on the server (UNIX_PEER).
    assert response.remote_address == Address("::", 0)
    assert response.tls is None

    # A port in the URL is a part of Host, not of where the connection goes.
    assert client.get(f"http://{HOST}:8123/who").json()["host"] == f"{HOST}:8123"
    assert client.request("DELETE", "http://127.0.0.1:1/who").json()["method"] == "DELETE"


def test_base_url_and_relative_urls(caller, service):
    path = service.listen()
    client = caller(unix_path=path, base_url="http://supervisor/")
    assert client.get("/who").json()["host"] == "supervisor"
    assert client.websocket("/ws", ["x"]) == [f"unix:{service.dir / 'api.sock'}", "echo x"]


def test_http2_with_prior_knowledge(caller, service):
    path = service.listen()
    client = caller(unix_path=path, http_version=HTTPVersion.HTTP_2)
    for _ in range(3):
        response = client.get(f"{URL}/who")
        assert response.http_version == "HTTP/2"
        assert response.json()["version"] == "HTTP/2"
        assert response.json()["listener"] == f"unix:{path}"
    assert response.remote_address == Address("::", 0)
    # Per request, on a client that negotiates otherwise.
    other = caller(unix_path=path)
    assert other.get(f"{URL}/who").http_version == "HTTP/1.1"
    assert other.get(f"{URL}/who", http_version=HTTPVersion.HTTP_2).http_version == "HTTP/2"


def test_bodies_are_streamed_in_both_directions(caller, service):
    path = service.listen()
    client = caller(unix_path=path)
    size, digest, chunks = client.download(f"{URL}/big?mib=12")
    assert size == 12 * MIB
    assert digest == hashlib.sha256(pattern(MIB) * 12).hexdigest()
    assert chunks > 1

    parts = [pattern(MIB)] * 6 + [b"tail"]
    response = client.upload(f"{URL}/hash", parts)
    assert response.text == f"{6 * MIB + 4} {hashlib.sha256(b''.join(parts)).hexdigest()}"
    # And one that is sent with its length.
    response = client.request("POST", f"{URL}/hash", content=b"x" * (3 * MIB))
    assert response.text == f"{3 * MIB} {hashlib.sha256(b'x' * (3 * MIB)).hexdigest()}"


def test_websocket(caller, service):
    path = service.listen()
    client = caller(unix_path=path)
    for url in (f"ws://{HOST}/ws", f"{URL}/ws"):
        assert client.websocket(url, ["a", "b ä"]) == [f"unix:{path}", "echo a", "echo b ä"]


def test_cookies_and_auth_work_as_over_tcp(caller, service):
    path = service.listen()
    client = caller(unix_path=path, auth=BasicAuth("user", "secret"))
    assert client.get(f"{URL}/login").text == "in"
    seen = client.get(f"{URL}/who").json()
    assert seen["cookie"] == "sid=abc"
    assert seen["authorization"] == BasicAuth("user", "secret").header
    # The jar goes by the URL's host: another name gets no cookie, though it is the same socket.
    assert client.get("http://other.internal/who", auth=None).json()["cookie"] is None


# ------------------------------------------------------------------ pooling
def test_keepalive_connections_are_pooled(caller, raw):
    server = raw()
    client = caller(unix_path=server.path)
    for i in range(20):
        assert client.get(f"{URL}/{i}").text == f"GET /{i} {HOST}"
    assert server.accepted == 1
    # Another host is another origin: it does not ride on the first one's connection.
    assert client.get("http://other.internal/x").text == "GET /x other.internal"
    assert server.accepted == 2


def test_no_keepalive(caller, raw):
    server = raw()
    client = caller(unix_path=server.path, limits=Limits(keepalive=False))
    for _ in range(3):
        assert client.get(f"{URL}/").status_code == 200
    assert server.accepted == 3
    assert all(headers.get("connection") == "close" for _, _, headers in server.requests)


def test_a_connection_the_server_closed_is_replaced(caller, raw):
    """The server ends each connection after one answer, without saying so."""
    server = raw(requests_per_connection=1)
    client = caller(unix_path=server.path)
    for i in range(8):
        assert client.get(f"{URL}/{i}").text == f"GET /{i} {HOST}"
    assert server.accepted == 8


def test_server_restart_on_the_same_path(caller, service):
    path = service.listen()
    client = caller(unix_path=path)
    assert client.get(f"{URL}/who").json()["listener"] == f"unix:{path}"
    server = service.srv.server
    for _ in range(3):
        server.stop_unix_listener(server.unix_listeners[0], grace=0)
        with pytest.raises(ConnectError, match=r"api\.sock"):
            client.get(f"{URL}/who")
        service.listen()
        assert client.get(f"{URL}/who").json()["listener"] == f"unix:{path}"
        assert client.websocket(f"{URL}/ws", ["x"]) == [f"unix:{path}", "echo x"]


def test_another_process_takes_the_path_over(caller, raw):
    first = raw()
    client = caller(unix_path=first.path)
    assert client.get(f"{URL}/a").status_code == 200
    first.close()
    second = raw(reply=lambda method, target, headers: answer("second"))
    for _ in range(3):
        assert client.get(f"{URL}/a").text == "second"
    assert second.accepted == 1


def test_limits_apply(caller, service):
    path = service.listen()
    client = caller(unix_path=path, limits=Limits(max_connections=1, max_response_body=MIB), timeout=Timeout(pool=0.3))
    blocked = threading.Thread(target=lambda: client.get(f"{URL}/slow"))
    blocked.start()
    assert service.service.entered.wait(DEADLINE)
    with pytest.raises(PoolTimeout):
        client.get(f"{URL}/who")
    service.service.release.set()
    blocked.join(DEADLINE)
    with pytest.raises(PayloadTooLargeError):
        client.get(f"{URL}/big?mib=2")
    assert client.get(f"{URL}/who").status_code == 200


# ------------------------------------------------------------------ pool isolation
def test_the_same_url_over_tcp_and_two_sockets(caller, service):
    """Three clients ask for one URL. Each gets the answer of its own transport, however often."""
    one, two = service.listen("one.sock"), service.listen("two.sock")
    url = f"{service.tcp}/who"
    over_tcp, over_one, over_two = caller(), caller(unix_path=one), caller(unix_path=two)
    for _ in range(5):
        assert over_tcp.get(url).json()["listener"] == "ip"
        assert over_one.get(url).json()["listener"] == f"unix:{one}"
        assert over_two.get(url).json()["listener"] == f"unix:{two}"
    assert over_tcp.get(url).remote_address.host == "127.0.0.1"
    assert over_one.get(url).remote_address == Address("::", 0)


def test_a_shared_pool_has_one_transport(form, service):
    one, two = service.listen("one.sock"), service.listen("two.sock")
    url = f"{service.tcp}/who"
    pool = ConnectionPool(unix_path=Path(one), trust_env=False)
    tcp_pool = ConnectionPool(trust_env=False)
    try:
        # Whoever borrows it without a configuration of its own gets its socket.
        borrower = Caller(form, pool=pool)
        same = Caller(form, pool=pool, unix_path=one)
        try:
            assert borrower.client.config.unix_path == one
            for _ in range(3):
                assert borrower.get(url).json()["listener"] == f"unix:{one}"
                assert same.get(url).json()["listener"] == f"unix:{one}"
        finally:
            borrower.close()
            same.close()
        # Another socket, or none, never shares its connections.
        with pytest.raises(ValueError, match="unix_path does not match the shared connection pool"):
            Caller(form, pool=pool, unix_path=two)
        with pytest.raises(ValueError, match="unix_path does not match the shared connection pool"):
            Caller(form, ClientConfig(trust_env=False), pool=pool)
        with pytest.raises(ValueError, match="unix_path does not match the shared connection pool"):
            Caller(form, pool=tcp_pool, unix_path=one)
        over_tcp = Caller(form, pool=tcp_pool)
        try:
            assert over_tcp.get(url).json()["listener"] == "ip"
        finally:
            over_tcp.close()
    finally:
        pool.close()
        tcp_pool.close()


def test_both_forms_share_a_pool(service):
    path = service.listen()
    pool = ConnectionPool(unix_path=path, trust_env=False)
    sync, asynchronous = Caller("sync", pool=pool), Caller("async", pool=pool)
    try:
        for _ in range(3):
            assert sync.get(f"{URL}/who").json()["listener"] == f"unix:{path}"
            assert asynchronous.get(f"{URL}/who").json()["listener"] == f"unix:{path}"
    finally:
        sync.close()
        asynchronous.close()
        pool.close()


# ------------------------------------------------------------------ redirects
def test_redirects_within_the_origin_are_followed(caller, service):
    path = service.listen()
    client = caller(unix_path=path)
    for to in ("/who?n=1", f"{URL}/who?n=1", f"http://{HOST}:80/who?n=1"):
        response = client.get(f"{URL}/redirect", params={"to": to})
        assert response.status_code == 200
        assert response.json()["target"] == "/who?n=1"
        assert len(response.history) == 1
    response = client.request("POST", f"{URL}/redirect", params={"to": "/who", "status": "307"}, content=b"x")
    assert response.json()["method"] == "POST"


@pytest.mark.parametrize(
    "to",
    ["http://elsewhere.example/who", f"https://{HOST}/who", f"http://{HOST}:8080/who", "//elsewhere.example/who"],
    ids=["host", "scheme", "port", "network-path"],
)
def test_a_redirect_to_another_origin_is_refused(caller, raw, to):
    """It can't be followed as it was meant: this client reaches nothing but the socket."""

    def reply(method: str, target: str, headers: dict[str, str]) -> bytes:
        return answer(b"", "302 Found", f"Location: {to}\r\n") if target == "/start" else answer("reached")

    server = raw(reply=reply)
    client = caller(unix_path=server.path, auth=BasicAuth("user", "secret"))
    with pytest.raises(InvalidRequestError, match="redirect to another origin") as refused:
        client.get(f"{URL}/start")
    assert "raw.sock" in str(refused.value)
    assert "follow_redirects=False" in str(refused.value)
    time.sleep(0.05)
    assert [target for _, target, _ in server.requests] == ["/start"]  # nothing went to the socket under the new name
    # The caller can still look at it.
    response = client.get(f"{URL}/start", follow_redirects=False)
    assert response.status_code == 302
    assert response.headers["location"] == to
    assert client.get(f"{URL}/after").text == "reached"


def test_a_tcp_client_still_follows_redirects_to_other_origins(caller, service):
    client = caller()
    port = service.tcp.rpartition(":")[2]
    response = client.get(f"{service.tcp}/redirect", params={"to": f"http://localhost:{port}/who"})
    assert response.json()["host"] == f"localhost:{port}"


# ------------------------------------------------------------------ TLS
@pytest.fixture
def tls_server(raw, pki):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(pki.server_cert, pki.server_key)
    # An advertisement that must not be followed: HTTP/3 has no way to the socket.
    return raw(
        "tls.sock",
        reply=lambda method, target, headers: answer(
            f"secure {headers.get('host')}", headers='Alt-Svc: h3=":443"; ma=3600\r\n'
        ),
        tls=context,
    )


def test_https_verifies_the_name_in_the_url(caller, tls_server, pki):
    client = caller(unix_path=tls_server.path, tls=pki.client_tls())
    for _ in range(3):  # Alt-Svc was advertised by the first answer
        response = client.get("https://localhost/")
        assert response.text == "secure localhost"
        assert response.http_version == "HTTP/1.1"
    assert response.tls is not None
    assert response.remote_address == Address("::", 0)
    assert tls_server.accepted == 1
    # The certificate is for localhost: another name in the URL fails, though the socket is the same.
    with pytest.raises(TLSError, match="certificate verify failed"):
        client.get("https://elsewhere.example/")
    # And so does a certificate nobody vouches for.
    with pytest.raises(TLSError, match="certificate verify failed"):
        caller(unix_path=tls_server.path).get("https://localhost/")
    assert caller(unix_path=tls_server.path, verify=False).get("https://elsewhere.example/").status_code == 200


def test_https_negotiates_http2(caller, raw, pki):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(pki.server_cert, pki.server_key)
    context.set_alpn_protocols(["h2", "http/1.1"])

    def serve_h2(conn: ssl.SSLSocket) -> None:
        assert conn.selected_alpn_protocol() == "h2"
        session = h2.connection.H2Connection(h2.config.H2Configuration(client_side=False))
        session.initiate_connection()
        conn.sendall(session.data_to_send())
        while data := conn.recv(65536):
            for event in session.receive_data(data):
                if isinstance(event, h2.events.RequestReceived):
                    authority = dict(event.headers)[b":authority"]
                    session.send_headers(event.stream_id, [(":status", "200")])
                    session.send_data(event.stream_id, b"h2 " + authority, end_stream=True)
            conn.sendall(session.data_to_send())

    server = raw("h2.sock", tls=context, handler=serve_h2)
    client = caller(unix_path=server.path, tls=pki.client_tls())
    for _ in range(3):
        response = client.get("https://localhost/")
        assert response.http_version == "HTTP/2"
        assert response.text == "h2 localhost"
    assert server.accepted == 1
    assert response.remote_address == Address("::", 0)


# ------------------------------------------------------------------ what is not offered
def some_resolver(host: str, port: int) -> list[str]:
    return ["127.0.0.1"]


@pytest.mark.parametrize(
    ("options", "message"),
    [
        ({"proxy": ProxyConfig("http://127.0.0.1:3128")}, "proxy"),
        ({"proxy": "socks5://127.0.0.1:1080"}, "proxy"),
        ({"address_filter": public_address_only}, "address_filter"),
        ({"resolver": some_resolver}, "resolver"),
        ({"resolver": NativeResolver()}, "resolver"),
        ({"local_address": "127.0.0.1"}, "local_address"),
        ({"http3": True}, "http3"),
        ({"http_version": HTTPVersion.HTTP_3}, "HTTP/3"),
    ],
    ids=["proxy", "proxy-url", "address_filter", "resolver", "native-resolver", "local_address", "http3", "h3-only"],
)
def test_settings_that_contradict_a_socket_are_refused_at_setup(form, sock_dir, options, message):
    path = str(sock_dir / "api.sock")
    if not isinstance(options.get("proxy"), str):  # the URL shortcut is the clients' and the pool's
        with pytest.raises(ValueError, match=f"unix_path cannot be combined with {message}"):
            ClientConfig(unix_path=path, **options)
    with pytest.raises(ValueError, match=f"unix_path cannot be combined with {message}"):
        Caller(form, unix_path=path, **options)
    with pytest.raises(ValueError, match=f"unix_path cannot be combined with {message}"):
        ConnectionPool(unix_path=path, **options)


@pytest.mark.parametrize(
    ("path", "error", "message"),
    [
        ("relative.sock", ValueError, "absolute path"),
        ("", ValueError, "absolute path"),
        ("/run/a\0b.sock", ValueError, "absolute path"),
        ("/" + "x" * 200, ValueError, "longer than"),
        (b"/run/api.sock", TypeError, "str or a path object"),
        (7, TypeError, "str or a path object"),
        (True, TypeError, "str or a path object"),
    ],
    ids=["relative", "empty", "nul", "long", "bytes", "int", "bool"],
)
def test_bad_paths_are_refused_at_setup(form, path, error, message):
    with pytest.raises(error, match=message):
        ClientConfig(unix_path=path)
    with pytest.raises(error, match=message):
        Caller(form, unix_path=path)


class BytesPath:
    def __fspath__(self) -> bytes:
        return b"/run/api.sock"


def test_paths_that_are_no_text_are_refused():
    with pytest.raises(TypeError, match="str or a path object, not one that gives bytes"):
        ClientConfig(unix_path=BytesPath())  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="valid Unicode"):
        ClientConfig(unix_path="/run/\udcff.sock")  # a file name that is no UTF-8, as os.fsdecode() gives it


def test_the_longest_path_fits(caller, sock_dir):
    limit = _core.UNIX_PATH_MAX
    assert limit in (103, 107)  # sizeof(sockaddr_un.sun_path) - 1 on macOS and on Linux
    longest = str(sock_dir / "s").ljust(limit, "x")
    assert ClientConfig(unix_path=longest).unix_path == longest
    with pytest.raises(ValueError, match=f"longer than {limit} bytes"):
        ClientConfig(unix_path=longest + "x")
    # Bytes count, not characters.
    with pytest.raises(ValueError, match=f"longer than {limit} bytes"):
        ClientConfig(unix_path=str(sock_dir / "s").ljust(limit - 1, "x") + "ä")
    server = RawServer(longest)
    try:
        assert caller(unix_path=longest).get(f"{URL}/").status_code == 200
    finally:
        server.close()


def test_http3_for_one_request_is_refused(caller, service):
    client = caller(unix_path=service.listen())
    with pytest.raises(InvalidRequestError, match="HTTP/3 cannot be used over a Unix domain socket"):
        client.get(f"https://{HOST}/who", http_version=HTTPVersion.HTTP_3)
    assert client.get(f"{URL}/who").status_code == 200


def test_proxies_of_the_environment_do_not_apply(form, service, monkeypatch, refused_port):
    for name in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "ALL_PROXY"):
        monkeypatch.setenv(name, f"http://127.0.0.1:{refused_port}")
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.delenv("no_proxy", raising=False)
    path = service.listen()
    client = Caller(form, ClientConfig(unix_path=path))  # trust_env is on
    try:
        assert client.client.config.trust_env is True
        assert client.get(f"{URL}/who").json()["listener"] == f"unix:{path}"
        assert client.websocket(f"{URL}/ws", []) == [f"unix:{path}"]
    finally:
        client.close()


# ------------------------------------------------------------------ errors
def test_missing_socket_file(caller, sock_dir):
    path = str(sock_dir / "missing.sock")
    client = caller(unix_path=path)
    with pytest.raises(ConnectError, match="No such file or directory") as failed:
        client.get(f"{URL}/")
    assert not isinstance(failed.value, ConnectTimeout)
    assert path in str(failed.value)
    with pytest.raises(ConnectError, match="No such file or directory") as failed:
        client.websocket(f"{URL}/ws", [])
    assert path in str(failed.value)


def test_nobody_listens(caller, sock_dir):
    path = str(sock_dir / "dead.sock")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as left:
        left.bind(path)
    client = caller(unix_path=path)
    with pytest.raises(ConnectError, match="Connection refused") as failed:
        client.get(f"{URL}/")
    assert path in str(failed.value)
    with pytest.raises(ConnectError, match="Connection refused"):
        client.websocket(f"{URL}/ws", [])
    # Not a socket at all.
    plain = sock_dir / "plain"
    plain.write_bytes(b"")
    with pytest.raises(ConnectError, match=str(plain)):
        caller(unix_path=plain).get(f"{URL}/")


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0, reason="root may connect anyway")
def test_permission_denied(caller, raw):
    server = raw()
    os.chmod(server.path, 0)
    client = caller(unix_path=server.path)
    with pytest.raises(ConnectError, match="Permission denied") as failed:
        client.get(f"{URL}/")
    assert server.path in str(failed.value)
    os.chmod(server.path, 0o600)
    assert client.get(f"{URL}/").status_code == 200


def test_connect_errors_are_retried_as_configured(caller, sock_dir):
    path = str(sock_dir / "late.sock")
    client = caller(unix_path=path, retries=RetryConfig(connect_retries=6, backoff_factor=0.05))
    started: list[RawServer] = []
    timer = threading.Timer(0.3, lambda: started.append(RawServer(path)))
    timer.start()
    try:
        assert client.get(f"{URL}/x").text == f"GET /x {HOST}"
    finally:
        timer.join()
        for server in started:
            server.close()
    with pytest.raises(ConnectError):
        caller(unix_path=path).get(f"{URL}/x")


class FullBacklog:
    """A socket that listens and accepts nothing, with as many connections waiting as it takes."""

    def __init__(self, path: str) -> None:
        self.path = path
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.listener.bind(path)
        self.listener.listen(0)
        self.waiting: list[socket.socket] = []
        while True:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.setblocking(False)
            try:
                s.connect(path)
            except BlockingIOError:
                s.close()
                break
            self.waiting.append(s)
            assert len(self.waiting) < 64

    def close(self) -> None:
        for s in [self.listener, *self.waiting]:
            s.close()


@pytest.mark.skipif(not LINUX, reason="a full backlog refuses at once elsewhere")
def test_connect_timeout_while_the_server_accepts_nothing(caller, sock_dir):
    full = FullBacklog(str(sock_dir / "full.sock"))
    try:
        client = caller(unix_path=full.path, timeout=Timeout(connect=0.3))
        started = time.monotonic()
        with pytest.raises(ConnectTimeout):
            client.get(f"{URL}/")
        assert 0.25 < time.monotonic() - started < 3
        with pytest.raises(ConnectTimeout):
            client.websocket(f"{URL}/ws", [])
    finally:
        full.close()


@pytest.mark.skipif(not LINUX, reason="a full backlog refuses at once elsewhere")
def test_a_connect_waits_for_room_in_the_backlog(caller, sock_dir):
    full = FullBacklog(str(sock_dir / "full.sock"))
    try:
        client = caller(unix_path=full.path, timeout=Timeout(connect=DEADLINE))

        def serve_all() -> None:
            time.sleep(0.3)
            for s in full.waiting:
                s.close()
            while True:
                conn, _ = full.listener.accept()
                with conn:
                    conn.settimeout(DEADLINE)
                    if conn.recv(65536):  # those that filled the backlog have left
                        conn.sendall(answer("room"))
                        return

        serving = threading.Thread(target=serve_all, daemon=True)
        serving.start()
        started = time.monotonic()
        assert client.get(f"{URL}/").text == "room"
        assert time.monotonic() - started > 0.2
        serving.join(DEADLINE)
    finally:
        full.close()


# ------------------------------------------------------------------ cancellation
def test_a_cancelled_request_frees_its_connection(service, sock_dir):
    path = service.listen()
    client = Caller("async", unix_path=path, limits=Limits(max_connections=1))
    try:
        task = client.start(client.client.get(f"{URL}/slow"))
        assert service.service.entered.wait(DEADLINE)
        task.cancel()
        with pytest.raises((asyncio.CancelledError, Exception)):
            task.result(DEADLINE)
        assert client.get(f"{URL}/who").status_code == 200  # the only slot is free again
    finally:
        client.close()


def test_a_read_timeout_frees_its_connection(caller, service):
    """The blocking form has no cancellation: its timeout abandons the request."""
    path = service.listen()
    client = caller(unix_path=path, limits=Limits(max_connections=1), timeout=Timeout(read=0.2))
    with pytest.raises(ReadTimeout):
        client.get(f"{URL}/slow")
    assert client.get(f"{URL}/who").status_code == 200


def test_a_server_that_reads_nothing_runs_into_the_write_timeout(caller, raw):
    """What the peer has taken is known for a Unix socket too: a stalled upload is noticed."""
    stop = threading.Event()
    server = raw(handler=lambda conn: stop.wait(DEADLINE))
    client = caller(unix_path=server.path, timeout=Timeout(write=0.3, read=5))
    started = time.monotonic()
    try:
        with pytest.raises(WriteTimeout):
            client.request("POST", f"{URL}/upload", content=b"x" * (16 * MIB))
        assert time.monotonic() - started < 4
    finally:
        stop.set()


@pytest.mark.skipif(not LINUX, reason="a full backlog refuses at once elsewhere")
def test_a_connect_is_cancelled(sock_dir):
    full = FullBacklog(str(sock_dir / "full.sock"))
    # As over TCP, a dial outlives the request it was for, until its connect timeout at the latest.
    client = Caller("async", unix_path=full.path, timeout=Timeout(connect=0.5))

    def cancel_one(make: Callable[[], Any]) -> None:
        task = client.start(make())
        time.sleep(0.2)
        assert not task.done()
        task.cancel()
        with pytest.raises((asyncio.CancelledError, Exception)):
            task.result(DEADLINE)

    try:
        for make in (lambda: client.client.get(f"{URL}/"), lambda: client.client.websocket(f"{URL}/ws")):
            cancel_one(make)  # the first use opens what the client keeps
            time.sleep(0.6)
            before = open_fds()
            cancel_one(make)
            wait_until(lambda before=before: open_fds() <= before, "the socket of the abandoned connect is closed")
    finally:
        client.close()
        full.close()


def test_closing_the_client_ends_what_is_in_flight(form, service):
    path = service.listen()
    client = Caller(form, unix_path=path)
    failures: list[BaseException] = []

    def ask() -> None:
        try:
            client.get(f"{URL}/slow")
        except BaseException as exc:
            failures.append(exc)

    asking = threading.Thread(target=ask)
    asking.start()
    assert service.service.entered.wait(DEADLINE)
    client.close()
    asking.join(DEADLINE)
    assert not asking.is_alive()
    assert len(failures) == 1


# ------------------------------------------------------------------ descriptors
@pytest.mark.skipif(not os.path.isdir("/proc/self/fd" if LINUX else "/dev/fd"), reason="cannot count descriptors")
def test_no_descriptor_is_left_open(form, service, sock_dir):
    path = service.listen()
    dead = str(sock_dir / "dead.sock")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as left:
        left.bind(dead)

    def cycle() -> None:
        client = Caller(form, unix_path=path)
        try:
            for _ in range(3):
                assert client.get(f"{URL}/who").status_code == 200
            assert client.get(f"{URL}/who", http_version=HTTPVersion.HTTP_2).status_code == 200
            assert client.websocket(f"{URL}/ws", ["x"])[1] == "echo x"
            assert client.download(f"{URL}/big?mib=1")[0] == MIB
        finally:
            client.close()
        for bad in (dead, str(sock_dir / "missing.sock")):
            failing = Caller(form, unix_path=bad)
            try:
                for _ in range(3):
                    with pytest.raises(ConnectError):
                        failing.get(f"{URL}/")
                with pytest.raises(ConnectError):
                    failing.websocket(f"{URL}/ws", [])
            finally:
                failing.close()

    cycle()  # the engine's threads and the server's bookkeeping are there from now on
    gc.collect()
    time.sleep(0.2)
    before = open_fds()
    for _ in range(10):
        cycle()
    gc.collect()
    wait_until(lambda: open_fds() <= before, f"no more than {before} descriptors open")


# ------------------------------------------------------------------ abstract sockets
@pytest.mark.skipif(not LINUX, reason="abstract sockets are a Linux feature")
def test_abstract_socket(caller, raw):
    name = f"\0wirehawk-test-{uuid.uuid4().hex}"
    server = raw(name)
    client = caller(unix_path=name)
    assert client.get(f"{URL}/x").text == f"GET /x {HOST}"
    assert server.accepted == 1
    server.close()
    with pytest.raises(ConnectError, match="Connection refused") as failed:
        client.get(f"{URL}/x")
    # Shown the way ss(8) and lsof(8) show such a name.
    assert f"@{name[1:]}" in str(failed.value)
    assert "\0" not in str(failed.value)


@pytest.mark.skipif(not LINUX, reason="abstract sockets are a Linux feature")
def test_abstract_names_are_checked(sock_dir):
    limit = _core.UNIX_PATH_MAX
    assert ClientConfig(unix_path="\0" + "n" * limit).unix_path == "\0" + "n" * limit  # no NUL ends it: one more fits
    for bad in ("\0", "\0a\0b", "\0" + "n" * (limit + 1)):
        with pytest.raises(ValueError):
            ClientConfig(unix_path=bad)


def test_abstract_names_need_linux(monkeypatch):
    monkeypatch.setattr(sys, "platform", "darwin")
    with pytest.raises(ValueError, match=r"abstract socket names .* exist on Linux only"):
        ClientConfig(unix_path="\0name")


# ------------------------------------------------------------------ ProxyResponse
@pytest.fixture(params=PROXY_FORMS)
def proxy_form(request: pytest.FixtureRequest) -> str:
    return str(request.param)


@pytest.fixture
def browser() -> Iterator[SyncClient]:
    with SyncClient(trust_env=False, cookie_jar=False) as c:
        yield c


def test_proxy_response_passes_http_on_to_a_socket(serve, proxy_form, service, browser):
    path = service.listen()
    upstream = ClientConfig(trust_env=False, unix_path=path)
    with proxied(serve, proxy_form, "http://addon.internal:8099", client=upstream) as srv:
        for _ in range(3):
            seen = browser.get(srv.url() + "/who?q=1").json()
            assert seen["listener"] == f"unix:{path}"
            assert seen["host"] == "addon.internal:8099"
            assert seen["target"] == "/who?q=1"
        # Both bodies are streamed through.
        parts = [pattern(MIB)] * 5
        response = browser.post(srv.url() + "/hash", content=iter(parts))
        assert response.text == f"{5 * MIB} {hashlib.sha256(b''.join(parts)).hexdigest()}"
        with browser.stream("GET", srv.url() + "/big?mib=10") as response:
            digest, size = hashlib.sha256(), 0
            for chunk in response.iter_bytes():
                digest.update(chunk)
                size += len(chunk)
        assert size == 10 * MIB
        assert digest.hexdigest() == hashlib.sha256(pattern(MIB) * 10).hexdigest()
        # A redirect of the upstream is the browser's to follow: it is passed on as it is.
        response = browser.get(srv.url() + "/redirect?to=http://elsewhere.example/", follow_redirects=False)
        assert response.status_code == 302
        assert response.headers["location"] == "http://elsewhere.example/"


def test_proxy_response_passes_a_websocket_on_to_a_socket(serve, proxy_form, service, browser):
    path = service.listen()
    upstream = ClientConfig(trust_env=False, unix_path=path)
    with proxied(serve, proxy_form, "http://addon.internal:8099", client=upstream) as srv:
        with browser.websocket(srv.url() + "/ws") as ws:
            assert ws.receive_text(DEADLINE) == f"unix:{path}"
            for i in range(50):
                ws.send_text(f"m{i}")
            assert [ws.receive_text(DEADLINE) for _ in range(50)] == [f"echo m{i}" for i in range(50)]


def test_proxy_response_without_the_upstream_is_a_502(serve, proxy_form, sock_dir, browser):
    upstream = ClientConfig(trust_env=False, unix_path=sock_dir / "missing.sock")
    with proxied(serve, proxy_form, "http://addon.internal", client=upstream) as srv:
        assert browser.get(srv.url() + "/who").status_code == 502
