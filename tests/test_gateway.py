"""Which requests go straight to an application with another interface (``wirehawk.web._gateway``), and the routing."""

from __future__ import annotations

import logging
import socket
from typing import Any
from unittest.mock import Mock

import pytest
from wirehawk import _core
from wirehawk._runtime.bridge import LoopBridge
from wirehawk.testing import make_mocked_sync_request
from wirehawk.web import (
    AccessLogConfig,
    Application,
    ClientDisconnect,
    ExecutionMode,
    HardenedServerConfig,
    RateLimit,
    Response,
    Route,
    SecurityHeadersConfig,
    ServerConfig,
    ServerLimits,
    StreamResponse,
)
from wirehawk.web._dispatch import AsyncDispatcher, ThreadedDispatcher
from wirehawk.web._gateway import Gateway, GatewayCall, ResponseHead, StartResponse, serve_wsgi

QUIET = AccessLogConfig(enabled=False)


class Nothing(Gateway):
    def answer(self, call: GatewayCall) -> None: ...


def make(app: Application, config: ServerConfig, threaded: bool) -> Any:
    if threaded:
        return ThreadedDispatcher(app, config=config)
    bridge = Mock() if config.client_disconnect is ClientDisconnect.CONTINUE else LoopBridge.current()
    return AsyncDispatcher(app, bridge, Mock(), Mock(), config=config)


def dispatcher(app: Application, threaded: bool = True, **config: Any) -> Any:
    return make(app, ServerConfig(**{"access_log": QUIET, **config}), threaded)


def mounted(path: str = "/{path:.*}", **options: Any) -> Application:
    app = Application()
    app.add_route("*", path, Nothing(), **options)
    return app


PATHS = [
    "",
    "/",
    "/a",
    "/a/",
    "/a/b/c",
    "//",
    "/a//b",
    "/a%2Fb",
    "/%61",
    "/a%0Ab",
    "/a%0a",
    "/a%0",
    "/a%",
    "/caf%C3%A9",
]
PATHS += ["/a?q=/b", "/a?q=%0A", "/b/x", "/ab", "/a%20b", "/A", "*", "/a/%2e%2e/b", "/a;b"]


@pytest.mark.parametrize("prefix", ["", "/a", "/a/b"])
@pytest.mark.parametrize("alone", [True, False])
def test_it_finds_what_the_router_finds(prefix: str, alone: bool) -> None:
    """Or nothing, and then the request goes the usual way."""
    app = mounted(prefix + "/{path:.*}")
    if not alone:
        app.add_route("GET", "/b/{id}", lambda r: Response())
    table = app.router._table
    short, found = dispatcher(app), 0
    for target in PATHS:
        request = make_mocked_sync_request("GET", target or "/")
        if (route := short.gateway_route(table, target)) is not None:
            found += 1
            assert app.router.resolve("GET", request._routing_path()).route is route, target
    assert found


def test_a_match_of_its_own_decides() -> None:
    class AnyCase(Route):
        def match(self, path: str) -> dict[str, str] | None:
            return super().match(path.lower())

    app = Application()
    app.router.add(AnyCase("*", "/files/{p:.*}", Nothing()))
    for path, params in (("/FILES/A", {"p": "a"}), ("/files/a/b", {"p": "a/b"}), ("/other", None), ("/", None)):
        found = app.router.resolve("GET", path)
        assert (None if found.route is None else found.params) == params, path
        assert dispatcher(app).gateway_route(app.router._table, path) is None


@pytest.mark.parametrize("prefix", ["", "/a", "/a/b"])
def test_a_rest_is_what_the_expression_finds(prefix: str) -> None:
    route = Route("*", prefix + "/{path:.*}", Nothing())
    assert route._rest == "path"
    assert route.regex is not None
    for path in ("/", "/a", "/a/", "/a/b", "/a/b/", "/a/b/c d", "/a\nb", "/a/b/\n", "", "x"):
        found = route.regex.fullmatch(path)
        assert route.match(path) == (None if found is None else found.groupdict()), path


def test_a_line_feed_in_the_path_is_no_route() -> None:
    app = mounted()
    assert dispatcher(app).gateway_route(app.router._table, "/a%0Ab") is None


def test_a_route_before_it_wins() -> None:
    app = Application()
    app.add_route("GET", "/native/{id}", lambda r: Response())
    app.add_route("*", "/{path:.*}", Nothing())
    found = dispatcher(app).gateway_route
    table = app.router._table
    assert found(table, "/native/1") is None
    assert found(table, "/other") is not None


@pytest.mark.parametrize("threaded", [True, False])
async def test_what_needs_a_look_at_each_request(threaded: bool) -> None:
    def plain(app: Application | None = None, **config: Any) -> bool:
        return bool(dispatcher(app or mounted(), threaded, **config).plain)

    assert plain()
    assert not plain(access_log=AccessLogConfig(enabled=True))
    assert not plain(strict_paths=True)
    assert not plain(security_headers=SecurityHeadersConfig())
    assert not plain(strict_forwarded=True, trusted_proxies=["10.0.0.0/8"])
    assert not plain(client_disconnect=ClientDisconnect.CANCEL)
    assert not dispatcher(mounted(), threaded, trusted_proxies=["10.0.0.0/8"]).direct_clients
    hooked = mounted()
    hooked.on_response_prepare.append(lambda request, response: None)
    assert not plain(hooked)
    assert not plain(Application(rate_limit=RateLimit(1, window=1)))
    assert not make(mounted(), HardenedServerConfig(access_log=QUIET), threaded).plain
    assert not make(mounted(), HardenedServerConfig(access_log=QUIET, strict_paths=False), threaded).plain


@pytest.mark.parametrize("option", [{"networks": ["192.0.2.0/24"]}, {"rate_limit": RateLimit(1, window=1)}])
def test_a_route_that_looks_at_its_requests(option: dict[str, Any]) -> None:
    app = mounted(**option)
    assert dispatcher(app).gateway_route(app.router._table, "/x") is None


def test_the_head_of_a_response() -> None:
    head = ResponseHead("404 Nowhere", [("A", "1"), ("content-length", "3")])
    assert (head.status, head.reason, head.length) == (404, "Nowhere", 3)
    assert list(head.headers) == [("A", "1"), ("content-length", "3")]
    assert ResponseHead("200", []).length is None
    for status, headers in (
        ("x", []),
        ("200 OK", None),
        ("200 OK", [("a",)]),
        (200, []),
    ):
        with pytest.raises((TypeError, ValueError)):
            ResponseHead(status, headers)


def test_the_gateway_is_abstract() -> None:
    with pytest.raises(TypeError):
        Gateway()  # type: ignore[abstract]


# ---------------------------------------------------------------- over a connection
LARGE = b"0123456789abcdef" * 2**19  # 8 MiB: more than the buffers of a socket hold


class Answering(Gateway):
    """Answers by the path, and notes which way each request came."""

    def __init__(self) -> None:
        self.short: list[bool] = []

    def answer(self, call: GatewayCall) -> StreamResponse | None:
        self.short.append(call._request is None)
        path = call._exchange.target
        if path == "/nothing":
            return None
        if path == "/raises":
            raise LookupError("before")
        if path == "/unsent":
            return Response(text="unsent")
        if path == "/echo":
            return call.respond(ResponseHead("200 OK", []), call.content.read())
        if path == "/late":
            call.respond(ResponseHead("200 OK", []), LARGE)
            raise LookupError("after")
        if path == "/exit":
            call.respond(ResponseHead("200 OK", []), LARGE)
            raise SystemExit
        return call.respond(ResponseHead("201 Made", [("X-Path", path)]), b"body")


def ask(srv: Any, target: str, method: str = "GET", body: bytes = b"") -> tuple[bytes, bytes]:
    with socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), timeout=10) as sock:
        length = f"Content-Length: {len(body)}\r\n" if body else ""
        sock.sendall(f"{method} {target} HTTP/1.1\r\nHost: a\r\nConnection: close\r\n{length}\r\n".encode() + body)
        data = bytearray()
        while chunk := sock.recv(2**20):
            data += chunk
    head, _, rest = bytes(data).partition(b"\r\n\r\n")
    return head, rest


@pytest.fixture(params=[ExecutionMode.AUTO, ExecutionMode.THREADED], ids=["auto", "threaded"])
def mode(request: pytest.FixtureRequest) -> Any:
    return request.param


@pytest.fixture(params=[True, False], ids=["short", "handler"])
def served(request: pytest.FixtureRequest, serve: Any, mode: ExecutionMode) -> Any:
    """A server with an :class:`Answering`, which requests reach on the short way or as an ordinary handler."""
    gateway = Answering()
    app = Application()
    app.add_route("*", "/{path:.*}", gateway)
    config: dict[str, Any] = {} if request.param else {"strict_paths": True}
    with serve(app, mode=mode, access_log=QUIET, limits=ServerLimits(max_body_size=1000), **config) as srv:
        yield srv
    assert gateway.short
    assert set(gateway.short) == {request.param}


def test_a_complete_response(served: Any) -> None:
    head, body = ask(served, "/x")
    assert head.startswith(b"HTTP/1.1 201 Made\r\n")
    assert b"x-path: /x" in head.lower()
    assert body == b"body"
    head, body = ask(served, "/x", "HEAD")
    assert b"content-length: 4" in head.lower()
    assert body == b""


def test_a_response_that_is_returned(served: Any) -> None:
    head, body = ask(served, "/unsent")
    assert head.startswith(b"HTTP/1.1 200 OK\r\n")
    assert body == b"unsent"


def test_a_request_body_and_its_limit(served: Any) -> None:
    assert ask(served, "/echo", "POST", b"a" * 1000)[1] == b"a" * 1000
    assert ask(served, "/echo", "POST", b"a" * 1001)[0].startswith(b"HTTP/1.1 413 ")
    ask(served, "/x")


@pytest.mark.parametrize("target", ["/nothing", "/raises"])
def test_no_response_is_a_500(served: Any, target: str, caplog: pytest.LogCaptureFixture) -> None:
    assert ask(served, target)[0].startswith(b"HTTP/1.1 500 ")
    [record] = [r for r in caplog.records if r.levelno >= logging.ERROR]
    assert record.exc_info is not None
    assert record.exc_info[0] is (TypeError if target == "/nothing" else LookupError)


@pytest.mark.filterwarnings("ignore::pytest.PytestUnraisableExceptionWarning")  # the SystemExit
@pytest.mark.parametrize("target", ["/late", "/exit"])
def test_an_error_after_the_response_leaves_it_whole(
    serve: Any, mode: ExecutionMode, target: str, caplog: pytest.LogCaptureFixture
) -> None:
    app = Application()
    app.add_route("*", "/{path:.*}", Answering())
    with serve(app, mode=mode, access_log=QUIET) as srv:
        assert ask(srv, target)[1] == LARGE
        assert ask(srv, "/x")[1] == b"body"
    errors = [r for r in caplog.records if r.levelno >= logging.ERROR and r.name.startswith("wirehawk")]
    assert len(errors) == (target == "/late")


@pytest.mark.parametrize("threaded", [True, False])
def test_security_headers_are_sent(serve: Any, threaded: bool) -> None:
    config = HardenedServerConfig(access_log=QUIET, strict_paths=False)
    app = Application(config=config)
    app.add_route("*", "/{path:.*}", Answering())
    with serve(app, mode=ExecutionMode.THREADED if threaded else ExecutionMode.AUTO) as srv:
        assert b"x-content-type-options: nosniff" in ask(srv, "/a%2Fb")[0].lower()


class Rest:
    """For what ``serve_wsgi`` leaves to Python."""

    def __init__(self, call: GatewayCall, start: StartResponse) -> None:
        self.call, self.start = call, start

    def finish(self, result: Any, chunk: bytes, chunks: Any) -> StreamResponse | None:
        head = self.start.head
        assert head is not None
        return self.call.respond(head, b"rest:" + chunk + b"".join(chunks))


class CallsNative(Gateway):
    def answer(self, call: GatewayCall) -> StreamResponse | None:
        assert isinstance(call.direct, _core.Exchange)

        def app(environ: dict[str, Any], start_response: Any) -> Any:
            start_response("200 OK", [])
            data = [environ["PATH_INFO"].encode(), b"|", environ["wsgi.input"].read()]
            return [b"".join(data)] if environ["PATH_INFO"] == "/one" else data

        result: StreamResponse | None = serve_wsgi(call.direct, app, {}, 0, call, Rest)
        assert result is None
        return result


def test_the_native_way(serve: Any, mode: ExecutionMode) -> None:
    app = Application()
    app.add_route("*", "/{path:.*}", CallsNative())
    with serve(app, mode=mode, access_log=QUIET) as srv:
        assert ask(srv, "/one", "POST", b"in")[1] == b"/one|in"
        assert ask(srv, "/more", "POST", b"in")[1] == b"rest:/more|in"
