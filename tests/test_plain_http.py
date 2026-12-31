"""HTTP and HTTPS side by side: which routes answer over plain HTTP, the same in both execution modes."""

from __future__ import annotations

import logging
import socket
import tempfile
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from ipaddress import ip_network
from pathlib import Path
from typing import Any

import pytest
from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion, SyncClient, SyncResponse
from wirehawk.testing import AsyncTestServer, SyncTestServer, make_mocked_async_request, make_mocked_sync_request
from wirehawk.web import (
    AdoptedListenConfig,
    Application,
    AsyncRequest,
    AsyncServer,
    AuthConfig,
    AuthPolicy,
    BanList,
    CORSConfig,
    ExecutionConfig,
    ExecutionMode,
    HardenedServerConfig,
    ListenConfig,
    LoginProtection,
    NetworkList,
    PlainHTTP,
    RateLimit,
    RateLimiter,
    RefusalConfig,
    RefusalReason,
    Refusals,
    Request,
    RequestKey,
    Response,
    Route,
    RouteTableDef,
    ServerConfig,
    SyncRequest,
    SyncServer,
    UnixListenConfig,
)
from wirehawk.web._dispatch import ThreadedDispatcher
from wirehawk.web.routing import RouteMatch

ALLOW, REDIRECT = PlainHTTP.ALLOW, PlainHTTP.REDIRECT
AUTO, THREADED = ExecutionMode.AUTO, ExecutionMode.THREADED
HOME = ["192.168.0.0/16", "fd00::/8"]
LOCAL, ELSEWHERE = ["127.0.0.0/8"], ["192.0.2.0/24"]
PROXY = {"trusted_proxies": ["127.0.0.1"]}

forms = pytest.mark.parametrize(
    ("mode", "is_async"),
    [
        pytest.param(AUTO, True, id="auto-async"),
        pytest.param(AUTO, False, id="auto-sync"),
        pytest.param(THREADED, False, id="threaded"),
    ],
)
makers = pytest.mark.parametrize("make", [make_mocked_async_request, make_mocked_sync_request], ids=["async", "sync"])


def handler_of(is_async: bool, run: Callable[[Request], Response] | None = None) -> Any:
    run = run or (lambda request: Response(text=f"{request.scheme} {request.method} {request.path_qs}"))

    async def async_handler(request: AsyncRequest) -> Response:
        return run(request)

    def sync_handler(request: SyncRequest) -> Response:
        return run(request)

    return async_handler if is_async else sync_handler


def middleware_of(mode: ExecutionMode, seen: list[str]) -> Any:
    async def async_middleware(request: AsyncRequest, handler: Any) -> Any:
        seen.append(request.path)
        return await handler(request)

    def sync_middleware(request: SyncRequest, handler: Any) -> Any:
        seen.append(request.path)
        return handler(request)

    return sync_middleware if mode is THREADED else async_middleware


@contextmanager
def running(app: Application, config: ServerConfig) -> Iterator[SyncServer]:
    server = SyncServer(app, config)
    server.start()
    try:
        yield server
    finally:
        server.stop()


class Both:
    """A running server with a listener for HTTP and one for HTTPS, and a client that trusts it."""

    def __init__(self, http: int, https: int, client: SyncClient) -> None:
        self.http, self.https, self.client = http, https, client

    def get(self, path: str, method: str = "GET", *, tls: bool = False, **kw: Any) -> SyncResponse:
        origin = f"https://127.0.0.1:{self.https}" if tls else f"http://127.0.0.1:{self.http}"
        kw.setdefault("follow_redirects", False)
        response = self.client.request(method, origin + path, **kw)
        response.read()
        return response


@pytest.fixture
def both(pki: Any) -> Any:
    @contextmanager
    def run(
        app: Application,
        mode: ExecutionMode = AUTO,
        version: HTTPVersion = HTTPVersion.HTTP_1_1,
        **config: Any,
    ) -> Iterator[Both]:
        listen = (ListenConfig(host="127.0.0.1", port=0), ListenConfig(host="127.0.0.1", port=0, tls=pki.server_tls()))
        server_config = ServerConfig(listen=listen, execution=ExecutionConfig(mode=mode), **config)
        client = ClientConfig(trust_env=False, http_version=version, tls=pki.client_tls())
        with running(app, server_config) as server, SyncClient(client) as c:
            http, https = (address.port for address in server.addresses)
            yield Both(http, https, c)

    return run


def location(app: Application, target: str = "/", headers: Any = (("Host", "ha.local:8080"),), **kw: Any) -> str | None:
    """Where the dispatcher sends a plain HTTP request without a server; ``None``: it serves it."""
    request = make_mocked_sync_request(kw.pop("method", "GET"), target, headers, app=app, **kw)
    answer = ThreadedDispatcher(app).barred(request, app.router._table.resolve(request.method, request.path))
    if answer is None:
        return None
    assert answer.status == 307
    return answer.headers["Location"]


def redirecting(**config: Any) -> Application:
    app = Application(plain_http=REDIRECT, config=ServerConfig(**config))
    app.add_route("GET", "/", handler_of(False))
    return app


# ------------------------------------------------------------------ the two ports
@forms
@pytest.mark.parametrize("version", [HTTPVersion.HTTP_1_1, HTTPVersion.HTTP_2])
@pytest.mark.parametrize("with_middleware", [False, True])
def test_a_route_is_redirected_or_served(
    both: Any, mode: ExecutionMode, is_async: bool, version: HTTPVersion, with_middleware: bool
) -> None:
    seen: list[str] = []
    app = Application(plain_http=REDIRECT, middlewares=[middleware_of(mode, seen)] if with_middleware else [])
    app.add_route("GET", "/page", handler_of(is_async))
    app.add_route("GET", "/hook", handler_of(is_async), plain_http=ALLOW)
    with both(app, mode, version) as server:
        response = server.get("/page?a=%2F&b=c%20d")
        assert (response.status_code, response.headers["Cache-Control"]) == (307, "no-store")
        assert response.headers["Location"] == f"https://127.0.0.1:{server.https}/page?a=%2F&b=c%20d"
        assert seen == []
        assert server.get("/hook").read() == b"http GET /hook"
        assert server.get("/page", tls=True).read() == b"https GET /page"
        assert server.get("/hook", tls=True).read() == b"https GET /hook"
        # And no loop: the client ends where it was sent.
        assert server.get("/page?x=1", follow_redirects=True).read() == b"https GET /page?x=1"


@forms
def test_one_route_of_an_open_application(both: Any, mode: ExecutionMode, is_async: bool) -> None:
    app = Application()
    app.add_route("GET", "/open", handler_of(is_async))
    app.add_route("GET", "/login", handler_of(is_async), plain_http=REDIRECT)
    with both(app, mode) as server:
        assert server.get("/open").status_code == 200
        assert server.get("/login").status_code == 307
        assert server.get("/unknown").status_code == 404


@forms
def test_other_methods_are_refused(both: Any, mode: ExecutionMode, is_async: bool) -> None:
    ran: list[str] = []

    def run(request: Request) -> Response:
        ran.append(request.method)
        return Response()

    app = Application(plain_http=REDIRECT)
    app.add_route("*", "/", handler_of(is_async, run))
    with both(app, mode) as server:
        for method in ("POST", "PUT", "DELETE", "OPTIONS"):
            response = server.get("/", method, content=b"" if method == "OPTIONS" else b"secret")
            assert (response.status_code, response.headers["Cache-Control"]) == (403, "no-store")
            assert b"HTTPS" in response.read()
            assert "Location" not in response.headers
        head = server.get("/", "HEAD")
        assert (head.status_code, head.read()) == (307, b"")
        assert ran == []
        assert server.get("/", "POST", tls=True, content=b"x").status_code == 200


@forms
def test_unknown_paths_get_the_policy_of_the_application(both: Any, mode: ExecutionMode, is_async: bool) -> None:
    app = Application(plain_http=REDIRECT)
    app.add_route("POST", "/hook", handler_of(is_async), plain_http=ALLOW)
    with both(app, mode) as server:
        assert server.get("/unknown").status_code == 307  # port 80 doesn't tell which paths exist
        assert server.get("/unknown", "POST", content=b"x").status_code == 403
        assert server.get("/hook", "POST", content=b"x").status_code == 200
        assert server.get("/hook").status_code == 307  # no route for GET
        assert server.get("/hook", follow_redirects=True).status_code == 405


@forms
def test_files(both: Any, mode: ExecutionMode, is_async: bool, tmp_path: Path) -> None:
    (tmp_path / "a.txt").write_text("a")
    app = Application(plain_http=REDIRECT)
    app.add_static("/files", tmp_path)
    app.add_static("/open", tmp_path, plain_http=ALLOW)
    with both(app, mode) as server:
        assert server.get("/files/a.txt").status_code == 307
        assert server.get("/files/a.txt", follow_redirects=True).read() == b"a"
        assert server.get("/open/a.txt").read() == b"a"


# ------------------------------------------------------------------ networks
@forms
def test_only_clients_of_these_networks_may_use_plain_http(both: Any, mode: ExecutionMode, is_async: bool) -> None:
    changing = NetworkList(ELSEWHERE)
    app = Application(plain_http=REDIRECT)
    app.add_route("GET", "/home", handler_of(is_async), plain_http=LOCAL)
    app.add_route("GET", "/other", handler_of(is_async), plain_http=ELSEWHERE)
    app.add_route("*", "/list", handler_of(is_async), plain_http=changing)
    with both(app, mode) as server:
        assert server.get("/home").status_code == 200
        assert server.get("/other").status_code == 307
        assert server.get("/other", tls=True).status_code == 200  # unlike `networks`: everybody may, over HTTPS
        assert server.get("/list").status_code == 307
        assert server.get("/list", "POST", content=b"x").status_code == 403
        changing.replace(LOCAL)
        assert server.get("/list").status_code == 200


@forms
def test_networks_of_the_application(both: Any, mode: ExecutionMode, is_async: bool) -> None:
    app = Application(plain_http=LOCAL)
    app.add_route("GET", "/", handler_of(is_async))
    app.add_route("GET", "/secret", handler_of(is_async), plain_http=REDIRECT)
    with both(app, mode) as server:
        assert (server.get("/").status_code, server.get("/unknown").status_code, server.get("/secret").status_code) == (
            200,
            404,
            307,
        )


def test_networks_go_by_the_client_behind_a_proxy() -> None:
    app = redirecting(trusted_proxies=["10.0.0.1"])
    app.add_route("GET", "/home", handler_of(False), plain_http=HOME)
    for client, served in (("192.168.1.5", True), ("fd00::5", True), ("203.0.113.9", False)):
        headers = [("Host", "ha.local"), ("X-Forwarded-For", client), ("X-Forwarded-Proto", "http")]
        assert (location(app, "/home", headers, remote="10.0.0.1") is None) is served
    # Nobody's header is believed but the proxy's
    forged = [("Host", "ha.local"), ("X-Forwarded-For", "192.168.1.5")]
    assert location(app, "/home", forged, remote="203.0.113.9") == "https://ha.local/home"


def test_the_ipv4_mapped_address_counts_as_ipv4() -> None:
    app = redirecting()
    app.add_route("GET", "/home", handler_of(False), plain_http=HOME)
    assert location(app, "/home", remote="::ffff:192.168.1.5") is None


def test_an_unlisted_proxy_that_passes_is_reported(caplog: pytest.LogCaptureFixture) -> None:
    app = redirecting()
    app.add_route("GET", "/home", handler_of(False), plain_http=HOME)
    assert (
        location(app, "/home", [("Host", "ha.local"), ("X-Forwarded-For", "203.0.113.9")], remote="192.168.1.2") is None
    )
    assert "trusted_proxies" in caplog.text


# ------------------------------------------------------------------ where it sends the client
@pytest.mark.parametrize(
    ("config", "host", "target", "expected"),
    [
        ({}, "ha.local", "/", "https://ha.local/"),
        ({}, "ha.local:8080", "/a%2Fb?q=%20", "https://ha.local/a%2Fb?q=%20"),
        ({}, "192.168.1.2:80", "//evil.example/x", "https://192.168.1.2//evil.example/x"),
        ({}, "[fd00::1]:8080", "/", "https://[fd00::1]/"),
        ({}, "HA.Local:8080", "/", "https://ha.local/"),
        ({}, "xn--bcher-kva.example", "/", "https://xn--bcher-kva.example/"),
        ({}, "ha.local:65535", "/", "https://ha.local/"),
        ({"https_port": 8443}, "ha.local:8080", "/", "https://ha.local:8443/"),
        ({"https_port": 443}, "ha.local:8080", "/", "https://ha.local/"),
        ({"https_port": 8443}, "[fd00::1]", "/", "https://[fd00::1]:8443/"),
        ({"public_origin": "https://home.example"}, "ha.local:8080", "/a?b", "https://home.example/a?b"),
        ({"public_origin": "https://home.example:8443"}, "", "/", "https://home.example:8443/"),
        # This origin tells no host for HTTPS
        ({"public_origin": "http://home.example:8080", "https_port": 8443}, "ha.local", "/", "https://ha.local:8443/"),
    ],
)
def test_location(config: dict[str, Any], host: str, target: str, expected: str) -> None:
    assert location(redirecting(**config), target, [("Host", host)]) == expected


@makers
@pytest.mark.parametrize("headers", [[("Host", "")], [("Host", "%65vil")], [("Host", "0x7f.1")], [("Host", "a:b")]])
def test_without_a_valid_host_there_is_nowhere_to_go(make: Any, headers: Any) -> None:
    app = redirecting()
    answer = ThreadedDispatcher(app).barred(make("GET", "/", headers, app=app), RouteMatch(None, {}))
    assert answer is not None
    assert (answer.status, "Location" in answer.headers) == (400, False)
    assert answer.headers["Cache-Control"] == "no-store"


@forms
def test_http_1_0_without_host(both: Any, mode: ExecutionMode, is_async: bool) -> None:
    app = Application(plain_http=REDIRECT)
    app.add_route("GET", "/", handler_of(is_async))
    with both(app, mode) as server, socket.create_connection(("127.0.0.1", server.http), 5) as sock:
        sock.sendall(b"GET / HTTP/1.0\r\n\r\n")
        assert b" 400 " in sock.makefile("rb").readline()


# ------------------------------------------------------------------ proxies
@pytest.mark.parametrize("origin", [{}, {"public_origin": "https://home.example"}, {"forwarded_origin": True}])
def test_a_trusted_proxy_tells_the_scheme(origin: dict[str, Any]) -> None:
    app = redirecting(trusted_proxies=["10.0.0.1"], **origin)

    def ask(proto: str | None, peer: str = "10.0.0.1", **kw: Any) -> bool:
        headers = [("Host", "home.example"), ("X-Forwarded-For", "203.0.113.9")]
        headers += [("X-Forwarded-Proto", proto)] if proto is not None else []
        return location(app, "/", headers, remote=peer, **kw) is None

    assert ask("https")
    assert ask("HTTPS")
    assert ask("wss")
    assert not ask("http")
    assert not ask("https, http")  # nobody can say which proxy wrote what
    assert not ask(None)
    assert not ask("https", peer="203.0.113.7")  # not a proxy: it says what it likes
    # The proxy speaks TLS to this server, but its client doesn't speak it to the proxy
    assert not ask("http", scheme="https")
    assert ask(None, scheme="https")
    assert ask("http", peer="203.0.113.7", scheme="https")


def test_a_request_past_the_outermost_proxy_tells_no_scheme() -> None:
    app = redirecting(trusted_proxies=["10.0.0.0/8"], proxy_hops=2)
    one = [("Host", "home.example"), ("X-Forwarded-For", "203.0.113.9"), ("X-Forwarded-Proto", "https")]
    assert location(app, "/", one, remote="10.0.0.1") is not None
    two = [("Host", "home.example"), ("X-Forwarded-For", "203.0.113.9, 10.0.0.2"), ("X-Forwarded-Proto", "https")]
    assert location(app, "/", two, remote="10.0.0.1") is None


@pytest.mark.parametrize(
    ("config", "forwarded", "expected"),
    [
        ({}, "home.example", "https://home.example/a"),
        ({}, "home.example:8080", "https://home.example/a"),
        ({}, None, "https://internal/a"),
        ({"https_port": 8443}, "home.example:8080", "https://home.example:8443/a"),
        ({"public_origin": "https://fixed.example"}, "home.example", "https://fixed.example/a"),
    ],
)
def test_location_behind_a_proxy(config: dict[str, Any], forwarded: str | None, expected: str) -> None:
    app = redirecting(trusted_proxies=["10.0.0.1"], **config)
    headers = [("Host", "internal:8123"), ("X-Forwarded-For", "203.0.113.9"), ("X-Forwarded-Proto", "http")]
    headers += [("X-Forwarded-Host", forwarded)] if forwarded else []
    assert location(app, "/a", headers, remote="10.0.0.1") == expected


def test_an_invalid_forwarded_host_is_a_400() -> None:
    app = redirecting(trusted_proxies=["10.0.0.1"])
    headers = [("Host", "a"), ("X-Forwarded-Proto", "http"), ("X-Forwarded-Host", "a, b")]
    request = make_mocked_sync_request("GET", "/", headers, app=app, remote="10.0.0.1")
    answer = ThreadedDispatcher(app).barred(request, RouteMatch(None, {}))
    assert answer is not None
    assert answer.status == 400


@forms
def test_the_port_of_the_server_is_not_that_of_its_proxy(both: Any, mode: ExecutionMode, is_async: bool) -> None:
    app = Application(plain_http=REDIRECT)
    app.add_route("GET", "/", handler_of(is_async))
    with both(app, mode, **PROXY) as server:
        proxied = {"X-Forwarded-For": "203.0.113.9", "X-Forwarded-Proto": "http", "X-Forwarded-Host": "home.example"}
        assert server.get("/", headers=proxied).headers["Location"] == "https://home.example/"
        assert server.get("/", headers=proxied | {"X-Forwarded-Proto": "https"}).status_code == 200


def test_a_proxy_that_does_not_tell_the_scheme_is_reported(caplog: pytest.LogCaptureFixture) -> None:
    app = redirecting(trusted_proxies=["10.0.0.1"])
    dispatcher = ThreadedDispatcher(app)
    match = app.router._table.resolve("GET", "/")

    def ask(headers: Any, remote: str = "10.0.0.1") -> None:
        request = make_mocked_sync_request("GET", "/", [("Host", "a"), *headers], app=app, remote=remote)
        assert dispatcher.barred(request, match) is not None

    ask([("X-Forwarded-Proto", "http")])
    ask([], "203.0.113.9")
    assert "X-Forwarded-Proto" not in caplog.text
    ask([("X-Forwarded-For", "203.0.113.9")])
    ask([("X-Forwarded-For", "203.0.113.9")])
    (record,) = [r for r in caplog.records if "X-Forwarded-Proto" in r.getMessage()]  # once, not per request
    assert record.levelno == logging.WARNING
    assert "10.0.0.1" in record.getMessage()


@makers
@pytest.mark.parametrize("trusted", [[], ["10.0.0.1"]])
def test_a_proxy_that_is_not_listed_is_reported(
    make: Any, trusted: list[str], caplog: pytest.LogCaptureFixture
) -> None:
    app = redirecting(trusted_proxies=trusted)
    dispatcher = ThreadedDispatcher(app)
    for sent in ([], [("X-Forwarded-Proto", "https")], [("X-Forwarded-Proto", "https")]):
        assert "trusted_proxies" not in caplog.text or sent
        request = make("GET", "/", [("Host", "a"), *sent], app=app, remote="10.0.0.7")
        assert dispatcher.barred(request, RouteMatch(None, {})) is not None
    (record,) = [r for r in caplog.records if "trusted_proxies" in r.getMessage()]  # once, not per request
    assert "10.0.0.7" in record.getMessage()


@pytest.mark.parametrize("option", ["plain_http", "networks"])
@pytest.mark.parametrize(
    ("name", "found"),
    [
        ("Forwarded", True),
        ("x-real-ip", True),
        ("X-FORWARDED-Anything", True),
        ("X-Forwarded-", True),
        ("X-Forwarded", False),
        ("Forwarded-X", False),
        ("Via", False),
    ],
)
def test_the_headers_that_only_proxies_send(
    serve: Any, caplog: pytest.LogCaptureFixture, option: str, name: str, found: bool
) -> None:
    """Read in the core on a server, and by the mocked request: the same names."""
    app = Application()
    app.add_route("GET", "/", handler_of(False), **{option: LOCAL})
    with serve(app) as server, SyncClient(ClientConfig(trust_env=False)) as client:
        assert client.get(server.url(), headers={name: "x"}).status_code == 200
    assert ("trusted_proxies" in caplog.text) is found
    mocked = make_mocked_sync_request("GET", "/", {name: "x"})
    assert mocked._channel.exchange.has_forwarding_headers is found


# ------------------------------------------------------------------ other listeners
@pytest.fixture
def short_path() -> Iterator[Path]:
    """For a socket file: tmp_path is too long for one on macOS."""
    with tempfile.TemporaryDirectory(prefix="wh-") as directory:
        yield Path(directory)


@pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="needs Unix domain sockets")
@pytest.mark.parametrize("trusted", [False, True])
def test_a_unix_socket_is_not_plain_http(short_path: Path, trusted: bool) -> None:
    app = Application(plain_http=REDIRECT)
    app.add_route("GET", "/", handler_of(False))
    config = ServerConfig(listen=[ListenConfig(host="127.0.0.1", port=0)], trusted_proxies=["::"] if trusted else [])
    path = short_path / "s"

    def ask(headers: bytes = b"") -> bytes:
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(5)
            sock.connect(str(path))
            sock.sendall(b"GET / HTTP/1.1\r\nHost: home.example\r\n" + headers + b"\r\n")
            return sock.recv(4096)

    with running(app, config) as server:
        server.start_unix_listener(UnixListenConfig(path=path))
        assert b" 200 " in ask()
        assert b" 200 " in ask(b"X-Forwarded-Proto: https\r\n")
        answer = ask(b"X-Forwarded-Proto: http\r\n")
        if trusted:
            assert b" 307 " in answer
            assert b"Location: https://home.example/" in answer.split(b"\r\n")
        else:
            assert b" 200 " in answer


@pytest.mark.skipif(not hasattr(socket, "socketpair"), reason="needs socket pairs")
@pytest.mark.parametrize("policy", [REDIRECT, HOME])
@pytest.mark.parametrize("mode", [AUTO, THREADED])
def test_an_adopted_connection_is_not_plain_http(mode: ExecutionMode, policy: Any) -> None:
    app = Application(plain_http=policy)
    app.add_route("GET", "/", handler_of(False))
    config = ServerConfig(
        listen=[ListenConfig(host="127.0.0.1", port=0)],
        execution=ExecutionConfig(mode=mode),
        trusted_proxies=["10.0.0.1"],
    )
    with running(app, config) as server:
        listener = server.start_adopted_listener(AdoptedListenConfig(name="tunnel"))

        def ask(address: str, headers: bytes = b"") -> bytes:
            ours, theirs = socket.socketpair()
            with ours:
                ours.settimeout(5)
                server.adopt_connection(listener, theirs, remote_address=address)
                ours.sendall(b"GET / HTTP/1.1\r\nHost: home.example\r\n" + headers + b"\r\n")
                return ours.recv(4096)

        assert b" 200 " in ask("203.0.113.5")  # wherever the client is
        assert b" 200 " in ask("203.0.113.5", b"X-Forwarded-Proto: http\r\n")  # nobody believes that one
        assert b" 307 " in ask("10.0.0.1", b"X-Forwarded-For: 203.0.113.5\r\nX-Forwarded-Proto: http\r\n")


# ------------------------------------------------------------------ WebSockets
@forms
def test_websocket_handshakes(both: Any, mode: ExecutionMode, is_async: bool) -> None:
    async def async_echo(request: AsyncRequest) -> None:
        async with await request.websocket() as ws:
            await ws.send_str("hi")

    def sync_echo(request: SyncRequest) -> None:
        with request.websocket() as ws:
            ws.send_str("hi")

    app = Application(plain_http=REDIRECT)
    echo: Any = async_echo if is_async else sync_echo
    app.websocket("/closed")(echo)
    app.websocket("/open", plain_http=ALLOW)(echo)
    app.websocket("/home", plain_http=LOCAL)(echo)
    upgrade = {
        "Connection": "Upgrade",
        "Upgrade": "websocket",
        "Sec-WebSocket-Version": "13",
        "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
    }

    def handshake(path: str) -> bytes:
        lines = [f"GET {path} HTTP/1.1", "Host: 127.0.0.1", *(f"{k}: {v}" for k, v in upgrade.items())]
        with socket.create_connection(("127.0.0.1", server.http), 5) as sock:
            sock.sendall("\r\n".join(lines).encode() + b"\r\n\r\n")
            return sock.recv(4096)

    with both(app, mode) as server:
        refused = handshake("/closed")
        assert b" 403 " in refused  # clients don't follow a redirect here
        assert b"HTTPS" in refused
        assert b" 101 " in handshake("/open")
        assert b" 101 " in handshake("/home")


@makers
def test_websocket_over_http_2(make: Any) -> None:
    app = Application(plain_http=REDIRECT)
    request = make("CONNECT", "/ws", [("Host", "a")], app=app)
    answer = ThreadedDispatcher(app).barred(request, RouteMatch(None, {}))
    assert answer is not None
    assert answer.status == 403


# ------------------------------------------------------------------ the order of the checks
@forms
def test_nothing_else_looks_at_the_request(both: Any, mode: ExecutionMode, is_async: bool) -> None:
    asked: list[str] = []

    def verify(request: Any) -> str | None:
        asked.append("verify")
        return "user"

    async def verify_async(request: Any) -> str | None:
        return verify(request)

    app = Application(
        plain_http=REDIRECT,
        auth=AuthConfig(
            principal=RequestKey("user", str), verify=verify_async if mode is AUTO else verify, challenges=["Test"]
        ),
        rate_limit=RateLimit(1, 3600),
    )
    app.add_route("GET", "/", handler_of(is_async))
    with both(app, mode) as server:
        for _ in range(3):
            assert server.get("/", headers={"Authorization": "Bearer x"}).status_code == 307
        assert asked == []
        assert server.get("/", tls=True).status_code == 200
        assert asked == ["verify"]


@forms
def test_bans_and_networks_come_first(both: Any, mode: ExecutionMode, is_async: bool) -> None:
    bans = BanList(exempt=())
    protection = LoginProtection(networks=RateLimiter(9, 60), accounts=RateLimiter(9, 60), bans=bans)
    app = Application(
        plain_http=REDIRECT,
        login_protection=protection,
    )
    app.add_route("GET", "/", handler_of(is_async))
    app.add_route("GET", "/inside", handler_of(is_async), networks=ELSEWHERE)
    with both(app, mode) as server:
        assert server.get("/inside").status_code == 403
        assert server.get("/").status_code == 307
        bans.ban("127.0.0.1")
        assert server.get("/").status_code == 403


@forms
def test_decoys_count_over_plain_http(both: Any, mode: ExecutionMode, is_async: bool) -> None:
    bans = BanList(strikes=1, exempt=())
    app = Application(plain_http=REDIRECT)
    app.add_route("GET", "/", handler_of(is_async))
    app.add_decoys(["/wp-login.php"], bans=bans)
    with both(app, mode) as server:
        assert server.get("/wp-login.php").status_code == 307
        assert bans.is_banned("127.0.0.1")


@forms
def test_preflights_are_answered_before(both: Any, mode: ExecutionMode, is_async: bool) -> None:
    app = Application(plain_http=REDIRECT, cors=CORSConfig(allowed_origins=["https://app.example"]))
    app.add_route("GET", "/", handler_of(is_async))
    origin = {"Origin": "https://app.example"}
    with both(app, mode) as server:
        assert server.get("/", "OPTIONS", headers=origin | {"Access-Control-Request-Method": "GET"}).status_code == 204
        response = server.get("/", headers=origin)
        assert response.status_code == 307
        assert response.headers["Access-Control-Allow-Origin"] == "https://app.example"


@forms
def test_the_body_is_not_asked_for(both: Any, mode: ExecutionMode, is_async: bool) -> None:
    app = Application(plain_http=REDIRECT)
    app.add_route("POST", "/", handler_of(is_async))
    with both(app, mode) as server, socket.create_connection(("127.0.0.1", server.http), 5) as sock:
        sock.sendall(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 9999999\r\nExpect: 100-continue\r\n\r\n")
        assert b" 403 " in sock.makefile("rb").readline()


@forms
def test_refusals_are_counted_and_redirects_are_not(both: Any, mode: ExecutionMode, is_async: bool) -> None:
    counted: list[Refusals] = []

    def on_refusals(refusals: Any) -> None:
        counted.extend(refusals)

    async def on_refusals_async(refusals: Any) -> None:
        on_refusals(refusals)

    report = RefusalConfig(on_refusals=on_refusals_async if mode is AUTO else on_refusals)
    app = Application(plain_http=REDIRECT, refusals=report)
    app.add_route("*", "/", handler_of(is_async))
    with both(app, mode) as server:
        server.get("/")
        for _ in range(2):
            server.get("/", "POST", content=b"x")
    assert [(r.reason, str(r.client), r.count) for r in counted] == [(RefusalReason.PLAIN_HTTP, "127.0.0.1/32", 2)]


# ------------------------------------------------------------------ start and changes at runtime
def two_tls(pki: Any, *ports: int) -> list[ListenConfig]:
    same = ports[0] == ports[1] != 0
    hosts = ["127.0.0.1", "127.0.0.2" if same else "127.0.0.1"]  # macOS has only the first one
    return [ListenConfig(host=h, port=p, tls=pki.server_tls()) for h, p in zip(hosts, ports, strict=True)]


@pytest.mark.parametrize("policy", [REDIRECT, HOME])
@pytest.mark.parametrize("mode", [AUTO, THREADED])
def test_several_https_ports_need_a_choice(pki: Any, mode: ExecutionMode, policy: Any) -> None:
    def start(app: Application, **config: Any) -> None:
        listen = two_tls(pki, 0, 0)
        with running(app, ServerConfig(listen=listen, execution=ExecutionConfig(mode=mode), **config)):
            pass

    of_route = Application()
    of_route.add_route("GET", "/", handler_of(False), plain_http=policy)
    for app in (Application(plain_http=policy), of_route):
        with pytest.raises(ValueError, match="https_port"):
            start(app)
    start(Application())
    start(Application(plain_http=policy), https_port=443)
    start(Application(plain_http=policy), public_origin="https://home.example")


def test_listeners_on_the_same_port_need_none(pki: Any) -> None:
    with socket.create_server(("127.0.0.1", 0)) as reserved:
        port = reserved.getsockname()[1]
    app = Application(plain_http=REDIRECT)
    try:
        with running(app, ServerConfig(listen=two_tls(pki, port, port))) as server:
            assert server._dispatcher is not None
            assert server._dispatcher.to_https.port == port
    except OSError:  # pragma: no cover - macOS has no 127.0.0.2
        pytest.skip("no second loopback address")


@forms
def test_a_route_that_comes_later(both: Any, mode: ExecutionMode, is_async: bool) -> None:
    app = Application(runtime_routes=True)
    with both(app, mode) as server:
        with app.update_routes() as update:
            update.add_route("GET", "/", handler_of(is_async), plain_http=REDIRECT)
        assert server.get("/").headers["Location"] == f"https://127.0.0.1:{server.https}/"


def test_a_route_that_comes_later_needs_a_choice_too(pki: Any) -> None:
    app = Application(runtime_routes=True)
    with running(app, ServerConfig(listen=two_tls(pki, 0, 0))):
        with pytest.raises(ValueError, match="https_port"):
            app.add_route("GET", "/", handler_of(False), plain_http=REDIRECT)
        app.add_route("GET", "/", handler_of(False), plain_http=ALLOW)
        assert len(app.router._table) == 1


@pytest.mark.parametrize("mode", [AUTO, THREADED])
def test_the_start_tells_where_clients_go(mode: ExecutionMode, caplog: pytest.LogCaptureFixture) -> None:
    config: dict[str, Any] = {
        "listen": [ListenConfig(host="127.0.0.1", port=0)],
        "execution": ExecutionConfig(mode=mode),
    }

    def start(app: Application, **more: Any) -> str:
        caplog.clear()
        with caplog.at_level(logging.INFO), running(app, ServerConfig(**config, **more)):
            pass
        return "\n".join(r.getMessage() for r in caplog.records if "plain HTTP" in r.getMessage())

    assert start(Application()) == ""
    assert "port 443" in start(Application(plain_http=REDIRECT))
    assert "port 8443" in start(Application(plain_http=HOME), https_port=8443)
    message = start(Application(plain_http=REDIRECT), public_origin="https://home.example")
    assert message == "plain HTTP is redirected to https://home.example where plain_http doesn't allow it"


# ------------------------------------------------------------------ the testing helpers
@pytest.mark.parametrize("tls", [False, True])
def test_sync_test_server(pki: Any, tls: bool) -> None:
    app = Application(plain_http=REDIRECT)
    app.add_route("GET", "/", handler_of(False))
    client = ClientConfig(trust_env=False, tls=pki.client_tls())
    with (
        SyncTestServer(app, tls=pki.server_tls() if tls else None) as server,
        SyncClient(client) as c,
        c.stream("GET", server.url("/"), follow_redirects=False) as response,
    ):
        assert response.status_code == (200 if tls else 307)


@pytest.mark.parametrize("tls", [False, True])
async def test_async_test_server(pki: Any, tls: bool) -> None:
    app = Application(plain_http=REDIRECT)
    app.add_route("GET", "/", handler_of(True))
    client = ClientConfig(trust_env=False, tls=pki.client_tls())
    async with (
        AsyncTestServer(app, tls=pki.server_tls() if tls else None) as server,
        AsyncClient(client) as c,
        c.stream("GET", server.url("/"), follow_redirects=False) as response,
    ):
        assert response.status_code == (200 if tls else 307)


async def test_async_server(pki: Any) -> None:
    app = Application(plain_http=REDIRECT)
    app.add_route("GET", "/", handler_of(True))
    listen = (ListenConfig(host="127.0.0.1", port=0), ListenConfig(host="127.0.0.1", port=0, tls=pki.server_tls()))
    server = AsyncServer(app, ServerConfig(listen=listen))
    await server.start()
    try:
        http, https = (address.port for address in server.addresses)
        async with AsyncClient(ClientConfig(trust_env=False, tls=pki.client_tls())) as client:
            async with client.stream("GET", f"http://127.0.0.1:{http}/", follow_redirects=False) as response:
                assert response.headers["Location"] == f"https://127.0.0.1:{https}/"
            async with client.stream("GET", f"http://127.0.0.1:{http}/", follow_redirects=True) as response:
                assert await response.read() == b"https GET /"
    finally:
        await server.stop()


# ------------------------------------------------------------------ the options
def test_values() -> None:
    assert Application().plain_http is ALLOW
    assert Application(plain_http=REDIRECT).plain_http is REDIRECT
    assert Application(plain_http=["10.0.0.0/8", "::ffff:192.0.2.0/120"]).plain_http == (
        ip_network("10.0.0.0/8"),
        ip_network("192.0.2.0/24"),
    )
    networks = NetworkList(HOME)
    assert Application(plain_http=networks).plain_http is networks
    assert Route("GET", "/", handler_of(False)).plain_http is None
    assert Route("GET", "/", handler_of(False), plain_http=ALLOW).plain_http is ALLOW


@pytest.mark.parametrize("value", ["allow", "redirect", "10.0.0.0/8", True, 1, b"allow"])
def test_wrong_types(value: Any) -> None:
    for make in (
        lambda: Application(plain_http=value),
        lambda: Route("GET", "/", handler_of(False), plain_http=value),
        lambda: Application().get("/", plain_http=value),
        lambda: Application().websocket("/", plain_http=value),
        lambda: RouteTableDef(plain_http=value),
    ):
        with pytest.raises(TypeError, match="plain_http"):
            make()


def test_wrong_networks() -> None:
    with pytest.raises(ValueError, match=r"plain_http.*REDIRECT"):
        Application(plain_http=[])
    with pytest.raises(ValueError, match="nonsense"):
        Application(plain_http=["nonsense"])
    with pytest.raises(TypeError, match="plain_http"):
        Application(plain_http=None)  # type: ignore[arg-type]


def test_https_port() -> None:
    assert ServerConfig().https_port is None
    assert HardenedServerConfig(https_port=8443).https_port == 8443
    for wrong in (0, -1, 65536):
        with pytest.raises(ValueError, match="https_port"):
            ServerConfig(https_port=wrong)
    for value in ("443", True, 443.0):
        with pytest.raises(TypeError, match="https_port"):
            ServerConfig(https_port=value)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="https_port and public_origin"):
        ServerConfig(https_port=8443, public_origin="https://home.example")
    ServerConfig(https_port=443, public_origin="https://home.example")
    ServerConfig(https_port=8443, public_origin="http://home.example")


def test_a_public_route_is_no_exception(both: Any) -> None:
    app = Application(plain_http=REDIRECT)
    app.add_route("GET", "/", handler_of(False), auth_policy=AuthPolicy.PUBLIC)
    with both(app) as server:
        assert server.get("/").status_code == 307
