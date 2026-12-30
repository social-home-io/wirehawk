"""``ProxyResponse``: a request passed on to another server, both bodies moved natively.

Each test runs in every form a handler can have: ``async def``, ``def`` in the
default mode, ``def`` behind an async middleware, and ``def`` in threaded mode.
"""

from __future__ import annotations

import asyncio
import contextlib
import gc
import hashlib
import logging
import socket
import ssl
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import replace
from typing import Any

import h2.config
import h2.connection
import h2.events
import pytest
from wirehawk import ConnectionClosedError, InvalidRequestError, ReadTimeout, WirehawkError
from wirehawk._runtime.bridge import LoopBridge
from wirehawk.client import AsyncClient, BasicAuth, ClientConfig, HTTPVersion, RetryConfig, SyncClient, Timeout
from wirehawk.http import URL
from wirehawk.testing import MockResponse, MockRouter
from wirehawk.web import (
    AccessLogConfig,
    Application,
    AsyncRequest,
    AsyncStreamResponse,
    AuthConfig,
    CompressionConfig,
    ExecutionMode,
    ProxyResponse,
    RequestKey,
    Response,
    ServerLimits,
    ServerTimeouts,
    StreamResponse,
    SyncRequest,
)
from wirehawk.web._channel import AsyncChannel, SyncChannel

FORMS = ["async", "sync", "behind", "threaded"]
MIB = 1024 * 1024
#: Handlers run as soon as the request's head is there.
UNBUFFERED = {"limits": ServerLimits(inline_body_limit=0)}


@pytest.fixture(params=FORMS)
def form(request: pytest.FixtureRequest) -> str:
    return str(request.param)


class Seen:
    """What the upstream got."""

    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []
        self.gone = threading.Event()  # a response could not be written any more
        self.started = threading.Event()
        self.release = threading.Event()

    @property
    def last(self) -> dict[str, Any]:
        return self.requests[-1]


def upstream_app(seen: Seen) -> Application:
    app = Application()

    @app.route("*", "/{path:.*}")
    async def echo(request: AsyncRequest) -> Response:
        body = await request.read()
        seen.requests.append(
            {
                "method": request.method,
                "target": request.path_qs,
                "headers": request.headers.multi_items(),
                "body": body,
                "peer": request.remote_address,
                "version": request.http_version,
            }
        )
        return Response(body=body or b"hello", headers={"X-Up": "1"})

    @app.post("/hash")
    async def digest(request: AsyncRequest) -> Response:
        h, n = hashlib.sha256(), 0
        async for chunk in request.iter_chunks():
            h.update(chunk)
            n += len(chunk)
        return Response(text=f"{n} {h.hexdigest()}")

    @app.get("/big")
    async def big(request: AsyncRequest) -> Response:
        return Response(body=pattern(24 * MIB))

    @app.get("/ticks")
    async def ticks(request: AsyncRequest) -> AsyncStreamResponse:
        resp = AsyncStreamResponse(content_type="text/event-stream")
        await resp.prepare(request)
        await resp.write(b"first")
        seen.started.set()
        try:
            while not seen.release.is_set():
                await asyncio.sleep(0.01)
                if request.query.get("quiet") is None:
                    await resp.write(b".")
        except ConnectionClosedError:
            seen.gone.set()
            raise
        await resp.write(b"last")
        return resp

    return app


def pattern(n: int) -> bytes:
    return hashlib.shake_128(b"wirehawk").digest(MIB) * (n // MIB) + b"tail" * ((n % MIB) // 4)


def handler_for(form: str, client: Any, make: Callable[[Any, Any], StreamResponse]) -> Any:
    async def async_handler(request: AsyncRequest) -> StreamResponse:
        return make(client, request)

    def sync_handler(request: SyncRequest) -> StreamResponse:
        return make(client, request)

    return async_handler if form == "async" else sync_handler


async def passing(request: AsyncRequest, handler: Any) -> Any:
    return await handler(request)


@contextmanager
def proxied(
    serve: Any,
    form: str,
    url: str,
    make: Callable[[Any, Any], StreamResponse] | None = None,
    *,
    client: ClientConfig | None = None,
    setup: Callable[[Application], None] | None = None,
    route: dict[str, Any] | None = None,
    server: dict[str, Any] | None = None,
    **options: Any,
) -> Iterator[Any]:
    """A server that passes everything on to ``url``."""
    config = client or ClientConfig(trust_env=False)
    outgoing: Any = AsyncClient(config=config) if form == "async" else SyncClient(config=config)
    app = Application(**options)
    if form == "behind":
        app.middlewares.append(passing)
    if setup is not None:
        setup(app)
    make = make or (lambda c, request: ProxyResponse(c, url))
    app.route("*", "/{path:.*}", **(route or {}))(handler_for(form, outgoing, make))
    mode = ExecutionMode.THREADED if form == "threaded" else ExecutionMode.AUTO
    with serve(app, mode=mode, handler_threads=8, **(server or {})) as srv:
        srv.outgoing = outgoing
        yield srv
    outgoing._close_pools() if form == "async" else outgoing.close()


@pytest.fixture
def seen() -> Seen:
    return Seen()


@pytest.fixture
def up(serve: Any, seen: Seen) -> Iterator[Any]:
    with serve(upstream_app(seen)) as srv:
        yield srv
        seen.release.set()


@pytest.fixture
def browser() -> Iterator[SyncClient]:
    with SyncClient(trust_env=False, decompress=False, cookie_jar=False) as c:
        yield c


def names(items: list[tuple[str, str]]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for name, value in items:
        out.setdefault(name.lower(), []).append(value)
    return out


def protocol(pki: Any, name: str) -> ClientConfig:
    version = {"h1": HTTPVersion.HTTP_1_1, "h2": HTTPVersion.HTTP_2, "h3": HTTPVersion.HTTP_3}[name]
    return ClientConfig(trust_env=False, tls=pki.client_tls(), http3=name == "h3", http_version=version)


@contextmanager
def raw_upstream(
    answer: Callable[[socket.socket], None], connections: int = 1, receive_buffer: int = 0
) -> Iterator[str]:
    """A server for byte-exact answers: ``answer`` gets each accepted connection."""
    with socket.create_server(("127.0.0.1", 0)) as listener:
        if receive_buffer:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, receive_buffer)
        listener.settimeout(10)

        def run() -> None:
            for _ in range(connections):
                try:
                    conn, _peer = listener.accept()
                except OSError:
                    return
                with conn:
                    conn.settimeout(10)
                    with contextlib.suppress(OSError):
                        answer(conn)

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        yield f"http://127.0.0.1:{listener.getsockname()[1]}"
    thread.join(5)


def read_head(conn: socket.socket) -> bytes:
    data = b""
    while b"\r\n\r\n" not in data:
        part = conn.recv(65536)
        if not part:
            break
        data += part
    return data


def raw_request(srv: Any, data: bytes, *, timeout: float = 10) -> bytes:
    """Everything the server answers to ``data`` until it closes the connection."""
    address = srv.server.addresses[0]
    with socket.create_connection((address.host, address.port), timeout=timeout) as s:
        s.sendall(data)
        out = b""
        while part := s.recv(65536):
            out += part
        return out


# ------------------------------------------------------------ passing on
def test_request_and_response_pass_through(serve, form, up, seen, browser):
    with proxied(serve, form, up.url()) as srv:
        r = browser.request("PATCH", srv.url() + "/a/b?x=1&x=2&y=%20", content=b"body", headers={"X-Mine": "yes"})
    assert (r.status_code, r.content, r.headers["x-up"]) == (200, b"body", "1")
    assert (seen.last["method"], seen.last["target"], seen.last["body"]) == ("PATCH", "/a/b?x=1&x=2&y=%20", b"body")
    got = names(seen.last["headers"])
    assert got["x-mine"] == ["yes"]
    assert got["content-length"] == ["4"]
    assert got["host"] == [up.url().removeprefix("http://")]


@pytest.mark.parametrize("version", ["h1", "h2", "h3"])
@pytest.mark.parametrize("inner", ["h1", "h2", "h3"])
def test_every_protocol_pair(serve, form, pki, seen, version, inner):
    body = pattern(3 * MIB)
    want = f"{len(body)} {hashlib.sha256(body).hexdigest()}"
    with (
        serve(upstream_app(seen), tls=pki.server_tls(), http3=True) as upstream,
        proxied(
            serve, form, upstream.url(), client=protocol(pki, inner), server={"tls": pki.server_tls(), "http3": True}
        ) as srv,
        SyncClient(config=protocol(pki, version)) as c,
    ):
        assert c.post(srv.url() + "/hash", content=body).text == want
        assert c.post(srv.url() + "/hash", content=iter([body[:MIB], body[MIB:]])).text == want
        assert c.post(srv.url() + "/x", content=b"small").content == b"small"
        assert seen.last["version"] == {"h1": "HTTP/1.1", "h2": "HTTP/2", "h3": "HTTP/3"}[inner]
        assert c.get(srv.url() + "/big").content == pattern(24 * MIB)
        assert c.get(srv.url() + "/").content == b"hello"


def test_connections_are_reused(serve, form, up, seen, browser):
    """Every kind of response frees its upstream connection."""
    with proxied(serve, form, up.url()) as srv:
        for path, method in [("/", "GET"), ("/", "POST"), ("/big", "GET"), ("/", "HEAD"), ("/", "GET")]:
            browser.request(method, srv.url() + path)
        peers = {str(r["peer"]) for r in seen.requests}
        assert len(seen.requests) >= 3
        assert len(peers) == 1


def test_bodies_are_not_collected(serve, form):
    """A slow reader slows the upstream down: nothing is gathered in between."""
    size, sent = 128 * MIB, 0

    def answer(conn: socket.socket) -> None:
        nonlocal sent
        read_head(conn)
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % size)
        block = b"x" * MIB
        while sent < size:
            conn.sendall(block)
            sent += MIB

    with raw_upstream(answer) as url, proxied(serve, form, url) as srv:
        address = srv.server.addresses[0]
        with socket.create_connection((address.host, address.port), timeout=10) as s:
            s.sendall(b"GET /big HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            time.sleep(0.7)
            assert sent < size / 2  # socket buffers and a few chunks
            got = 0
            while part := s.recv(1 << 20):
                got += len(part)
        assert got > size


def test_response_head_and_chunks_arrive_at_once(serve, form, up, seen, browser):
    with proxied(serve, form, up.url()) as srv, browser.stream("GET", srv.url() + "/ticks?quiet=1") as r:
        chunks = r.iter_bytes()
        assert next(chunks) == b"first"
        assert r.headers["content-type"] == "text/event-stream"
        seen.release.set()
        assert b"".join(chunks) == b"last"


def test_request_body_is_streamed_and_an_early_answer_passes(serve, form, browser):
    """The upstream's answer arrives while the client is still sending its body."""
    got_first = threading.Event()

    def answer(conn: socket.socket) -> None:
        data = read_head(conn)
        while b"first" not in data:
            data += conn.recv(65536)
        got_first.set()
        conn.sendall(b"HTTP/1.1 403 Nope\r\nContent-Length: 2\r\nConnection: close\r\n\r\nno")

    with raw_upstream(answer) as url, proxied(serve, form, url, server=UNBUFFERED) as srv:
        address = srv.server.addresses[0]
        with socket.create_connection((address.host, address.port), timeout=10) as s:
            s.sendall(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\nfirst")
            assert got_first.wait(5)
            data = s.recv(65536)
            assert data.startswith(b"HTTP/1.1 403 Nope\r\n")
            assert data.endswith(b"no")


@pytest.mark.parametrize(
    "head",
    [
        b"HTTP/1.1 204 No Content\r\n\r\n",
        b'HTTP/1.1 304 Not Modified\r\nETag: "x"\r\n\r\n',
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
    ],
    ids=["204", "304", "empty"],
)
def test_responses_without_body(serve, form, head, browser):
    def answer(conn: socket.socket) -> None:
        for _ in range(2):
            read_head(conn)
            conn.sendall(head)

    with raw_upstream(answer) as url, proxied(serve, form, url) as srv:
        for _ in range(2):  # the second one needs the connection of the first
            r = browser.get(srv.url() + "/")
            assert (r.status_code, r.content) == (int(head[9:12]), b"")


@pytest.mark.parametrize(
    ("method", "status", "headers", "body"),
    [
        ("HEAD", "200", [], b""),
        ("GET", "204", [], b""),
        ("GET", "304", [], b""),
        ("GET", "200", [("content-length", "0")], b""),
        ("GET", "200", [("content-length", "5")], b"whole"),
    ],
    ids=["head", "204", "304", "empty", "whole"],
)
def test_an_upstream_that_never_ends_its_stream(serve, form, method, status, headers, body, browser):
    """The client has its whole answer: the HTTP/2 stream is not kept for an end that doesn't come."""
    reset = threading.Event()

    def answer(sock: socket.socket) -> None:
        conn = h2.connection.H2Connection(h2.config.H2Configuration(client_side=False))
        conn.initiate_connection()
        sock.sendall(conn.data_to_send())
        while data := sock.recv(65536):
            for event in conn.receive_data(data):
                if isinstance(event, h2.events.RequestReceived):
                    conn.send_headers(event.stream_id, [(":status", status), *headers])
                    if body:
                        conn.send_data(event.stream_id, body)
                elif isinstance(event, h2.events.StreamReset):
                    reset.set()
            sock.sendall(conn.data_to_send())

    config = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_2, timeout=Timeout(read=None))
    with raw_upstream(answer) as url, proxied(serve, form, url, client=config) as srv:
        r = browser.request(method, srv.url() + "/")
        assert (r.status_code, r.content) == (int(status), body)
        assert reset.wait(4)


def test_an_answer_without_a_length(serve, form, browser):
    """Small HTTP/1.0 servers end the body with the connection."""

    def answer(conn: socket.socket) -> None:
        read_head(conn)
        conn.sendall(b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\n" + b"x" * 100_000)

    with raw_upstream(answer) as url, proxied(serve, form, url) as srv:
        r = browser.get(srv.url() + "/")
    assert (r.status_code, r.content) == (200, b"x" * 100_000)


def test_head_keeps_the_length(serve, form, browser):
    def answer(conn: socket.socket) -> None:
        for _ in range(2):
            assert read_head(conn).startswith(b"HEAD ")
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 12345\r\n\r\n")

    with raw_upstream(answer) as url, proxied(serve, form, url) as srv:
        for _ in range(2):
            r = browser.head(srv.url() + "/")
            assert (r.status_code, r.headers["content-length"], r.content) == (200, "12345", b"")


def test_response_headers(serve, form, browser):
    def answer(conn: socket.socket) -> None:
        read_head(conn)
        conn.sendall(
            b"HTTP/1.1 299 Sehr gut\r\nSet-Cookie: a=1; Path=/\r\nSet-Cookie: b=2\r\nContent-Encoding: gzip\r\n"
            b'Connection: close, X-Hop\r\nX-Hop: 1\r\nKeep-Alive: timeout=5\r\nAlt-Svc: h3=":443"\r\n'
            b"Server: theirs\r\nX-Utf8: \xc3\x9c\r\nContent-Length: 3\r\n\r\nraw"
        )

    def make(client: Any, request: Any) -> ProxyResponse:
        resp = ProxyResponse(client, url)
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Server"] = "ours"
        resp.headers["Content-Length"] = "999"  # not the application's to set
        resp.set_cookie("c", "3")
        return resp

    with raw_upstream(answer) as url, proxied(serve, form, url, make) as srv:
        r = browser.get(srv.url() + "/")
    assert (r.status_code, r.reason_phrase, r.content) == (299, "Sehr gut", b"raw")
    got = names(r.headers.multi_items())
    assert [c.split(";")[0] for c in got["set-cookie"]] == ["a=1", "b=2", "c=3"]
    assert got["content-encoding"] == ["gzip"]
    assert got["content-length"] == ["3"]
    assert got["server"] == ["ours"]
    assert got["x-frame-options"] == ["DENY"]
    assert got["x-utf8"][0].encode("latin-1") == b"\xc3\x9c"
    assert not {"x-hop", "keep-alive", "alt-svc"} & got.keys()


def test_client_settings_stay_out(serve, form, up, seen, browser):
    """No default headers, cookies, auth or redirects of the client, and nothing is stored in its jar."""
    config = ClientConfig(trust_env=False, headers={"X-Default": "1"})
    with proxied(serve, form, up.url(), client=config) as srv:
        srv.outgoing.cookies.bind(URL.parse(up.url()))
        srv.outgoing.cookies.set("jar", "1")
        srv.outgoing.auth = BasicAuth("u", "p")
        browser.request("GET", srv.url() + "/", headers={"Accept": "a/b"})
        got = names(seen.last["headers"])
        assert "x-default" not in got
        assert not {"cookie", "authorization"} & got.keys()
        assert got["accept"] == ["a/b"]


def test_redirects_pass_through(serve, form, browser):
    def answer(conn: socket.socket) -> None:
        read_head(conn)
        conn.sendall(b"HTTP/1.1 302 Found\r\nLocation: /there\r\nSet-Cookie: s=1\r\nContent-Length: 0\r\n\r\n")

    with raw_upstream(answer) as url, proxied(serve, form, url) as srv:
        r = browser.get(srv.url() + "/", follow_redirects=False)
        assert (r.status_code, r.headers["location"]) == (302, "/there")
        assert not list(srv.outgoing.cookies)


# ------------------------------------------------------------ request headers
def test_connection_headers_are_dropped(serve, form, up, seen):
    with proxied(serve, form, up.url()) as srv:
        raw_request(
            srv,
            b"GET / HTTP/1.1\r\nHost: public.test\r\nConnection: close, X-Hop\r\nX-Hop: 1\r\nTE: trailers\r\n"
            b"Keep-Alive: 1\r\nProxy-Authorization: x\r\nProxy-Connection: x\r\nExpect: 100-continue\r\n"
            b"X-End: 1\r\n\r\n",
        )
    got = names(seen.last["headers"])
    assert got.keys() - {"connection"} == {"host", "x-end", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto"}
    assert "X-Hop" not in "".join(got.get("connection", []))
    assert got["x-forwarded-host"] == ["public.test"]


def test_claims_of_an_untrusted_client_are_dropped(serve, form, up, seen, browser):
    forged = {
        "X-Forwarded-For": "1.1.1.1",
        "X-Forwarded-Host": "evil",
        "X-Forwarded-Proto": "https",
        "X-Forwarded-Prefix": "/evil",
        "X_Forwarded_For": "1.1.1.2",
        "X-Real-IP": "1.1.1.1",
        "Forwarded": "for=1.1.1.1",
    }
    with proxied(serve, form, up.url()) as srv:
        browser.get(srv.url() + "/", headers=forged)
    got = names(seen.last["headers"])
    assert got["x-forwarded-for"] == ["127.0.0.1"]
    assert got["x-forwarded-host"] == [srv.url().removeprefix("http://")]
    assert got["x-forwarded-proto"] == ["http"]
    assert not {"x_forwarded_for", "x-real-ip", "forwarded", "x-forwarded-prefix"} & got.keys()


def test_a_trusted_proxy_is_extended(serve, form, up, seen, browser):
    sent = {
        "X-Forwarded-For": "192.0.2.7",
        "X-Forwarded-Host": "public.test",
        "X-Forwarded-Proto": "https",
        "X-Forwarded-Prefix": "/p",
        "X-Real-IP": "192.0.2.7",
        "Forwarded": "for=192.0.2.9",
    }
    config = {"trusted_proxies": ["127.0.0.0/8"]}
    with proxied(serve, form, up.url(), server=config) as srv:
        browser.get(srv.url() + "/", headers=sent)
    got = names(seen.last["headers"])
    assert got["x-forwarded-for"] == ["192.0.2.7, 127.0.0.1"]
    assert got["x-forwarded-host"] == ["public.test"]
    assert got["x-forwarded-proto"] == ["https"]
    assert got["x-forwarded-prefix"] == ["/p"]
    assert got["x-real-ip"] == ["192.0.2.7"]
    assert "forwarded" not in got


def test_set_and_remove_headers(serve, form, up, seen, browser):
    def make(client: Any, request: Any) -> ProxyResponse:
        return ProxyResponse(
            client,
            up.url(),
            set_headers={"X-User-Id": "7", "X-Name": "Zoë", "X-Other": "Žofie", "Host": "addon.local"},
            remove_headers=["Cookie", "x-token", "X-Forwarded-For"],
        )

    with proxied(serve, form, up.url(), make) as srv:
        browser.get(
            srv.url() + "/",
            headers=[("x-user-id", "1"), ("X_User_Id", "2"), ("Cookie", "a=1"), ("X-Token", "s"), ("X_Token", "s")],
        )
    got = names(seen.last["headers"])
    assert got["x-user-id"] == ["7"]
    assert got["x-name"][0].encode("latin-1").decode() == "Zoë"
    assert got["x-other"][0].encode("latin-1").decode() == "Žofie"
    assert got["host"] == ["addon.local"]
    assert not {"x_user_id", "cookie", "x-token", "x_token", "x-forwarded-for"} & got.keys()


def test_a_client_cannot_have_a_set_header_dropped(serve, form, up, seen):
    def make(client: Any, request: Any) -> ProxyResponse:
        return ProxyResponse(client, up.url(), set_headers={"X-User-Id": "7"})

    with proxied(serve, form, up.url(), make) as srv:
        raw_request(srv, b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close, X-User-Id, X-Forwarded-For\r\n\r\n")
    got = names(seen.last["headers"])
    assert got["x-user-id"] == ["7"]
    assert got["x-forwarded-for"] == ["127.0.0.1"]


def test_split_cookies_are_joined(serve, form, up, seen):
    with proxied(serve, form, up.url()) as srv:
        raw_request(srv, b"GET / HTTP/1.1\r\nHost: x\r\nCookie: a=1\r\nCookie: b=2\r\nConnection: close\r\n\r\n")
    assert names(seen.last["headers"])["cookie"] == ["a=1; b=2"]


# ------------------------------------------------------------ paths
@pytest.mark.parametrize(
    ("base", "sent", "want"),
    [
        ("", "/", "/"),
        ("", "/a%2Fb/%C3%BC?q=%2F", "/a%2Fb/%C3%BC?q=%2F"),
        ("", "//evil.test/x", "//evil.test/x"),
        ("/base", "/a", "/base/a"),
        ("/base/", "/a/", "/base/a/"),
        ("/base", "/", "/base/"),
    ],
)
def test_the_requests_own_path(serve, form, up, seen, base, sent, want):
    with proxied(serve, form, up.url() + base) as srv:
        raw_request(srv, b"GET " + sent.encode() + b" HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
    assert seen.last["target"] == want


@pytest.mark.parametrize(
    ("path", "want"),
    [
        (None, "/x/a%2Fb%20c/%64"),  # match_info: as the client wrote it
        ("/a b/ü%", "/x/a%20b/%C3%BC%25"),
        ("a?b#c", "/x/a%3Fb%23c"),
        ("", "/x/"),
        ("d", "/x/%64"),
    ],
)
def test_a_given_path(serve, form, up, seen, path, want):
    def make(client: Any, request: Any) -> ProxyResponse:
        given = request.match_info["path"].partition("/")[2] if path is None else path
        return ProxyResponse(client, up.url() + "/x", path=given)

    with proxied(serve, form, up.url(), make) as srv:
        raw_request(srv, b"GET /addon/a%2Fb%20c/%64?q=1 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
    assert seen.last["target"] == want + "?q=1"


@pytest.mark.parametrize(
    "path",
    [
        "/..",
        "/a/../b",
        "/%2e%2e/b",
        "/a/%2E./b",
        "/a%2F..%2Fb",
        "/a\\..\\b",
        "/a%5C..%5Cb",
        "/./a",
        "/a/..;x=1/b",
        # for servers that trim segments or cut paths at NUL
        "/a/..%20/b",
        "/a/..%09",
        "/a/..%00.txt",
        # for servers that decode overlong UTF-8
        "/a/%c0%ae%C0%AE/b",
        "/a%c0%af..%c1%9cb",
        "/a/%e0%80%ae./b",
        "/a/%f0%80%80%ae./b",
        "/a/%f8%80%80%80%ae./b",
        "/a/%fc%80%80%80%80%ae./b",
        "/a/..%f0%80%81%9cb",
        "/a/..%c0%2fb",
        "/a/..%c0/b",
        "/a/..%c1%1cb",
        "/a/%c0%2e%c0./b",
        "/a/..%c0%80.txt",
        # the separator in front belongs to an invalid sequence for some, and stands alone for others
        "/a/%c1/../admin",
        "/a/%C1%2f../admin",
        "/a/%c0\\..\\admin",
        "/a/%c0%5c../admin",
        "/a/%e0%81/../admin",
        "/a/%f0%80%81/../admin",
        "/a/%c1/%c0%ae/b",
        "/a/..%c1/..",
    ],
)
def test_dot_segments_are_refused(serve, form, up, seen, path):
    with proxied(serve, form, up.url() + "/base") as srv:
        answer = raw_request(srv, b"GET " + path.encode() + b" HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
    assert answer.startswith(b"HTTP/1.1 400 ")
    assert not seen.requests


RAW_OVERLONG = [
    b"/a/\xc0\xae\xc0\xae/b",
    b"/a/\xe0\x80\xae./b",
    b"/a/..\xc0\xafb",
    b"/a/%c0\xae%c0\xae/b",
    b"/a/\xc1/../b",
]


def request_headers(path: bytes) -> list[tuple[bytes, bytes]]:
    return [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"localhost"), (b":path", path)]


@pytest.mark.parametrize("path", RAW_OVERLONG)
def test_overlong_dots_as_raw_bytes_over_http2(serve, form, up, seen, pki, path):
    """HTTP/1.1 refuses such bytes; here they are sent on percent-encoded."""
    with proxied(serve, form, up.url(), server={"tls": pki.server_tls()}) as srv:
        address = srv.server.addresses[0]
        ctx = ssl.create_default_context(cafile=str(pki.ca))
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.set_alpn_protocols(["h2"])
        with (
            socket.create_connection((address.host, address.port), timeout=10) as raw,
            ctx.wrap_socket(raw, server_hostname="localhost") as s,
        ):
            conn = h2.connection.H2Connection(
                h2.config.H2Configuration(client_side=True, validate_outbound_headers=False, header_encoding=None)
            )
            conn.initiate_connection()
            conn.send_headers(1, request_headers(path), end_stream=True)
            s.sendall(conn.data_to_send())
            status = None
            while status is None:
                data = s.recv(65536)
                assert data
                for event in conn.receive_data(data):
                    if isinstance(event, h2.events.ResponseReceived):
                        status = dict(event.headers)[b":status"]
    assert status == b"400"
    assert not seen.requests


@pytest.mark.parametrize("path", RAW_OVERLONG)
def test_overlong_dots_as_raw_bytes_over_http3(serve, form, up, seen, pki, path):
    from aioquic.asyncio import connect
    from aioquic.asyncio.protocol import QuicConnectionProtocol
    from aioquic.h3.connection import H3_ALPN, H3Connection
    from aioquic.h3.events import HeadersReceived
    from aioquic.quic.configuration import QuicConfiguration

    class Peer(QuicConnectionProtocol):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            self.h3 = H3Connection(self._quic)
            self.status: asyncio.Future[bytes] = asyncio.get_running_loop().create_future()

        def quic_event_received(self, event: Any) -> None:
            for got in self.h3.handle_event(event):
                if isinstance(got, HeadersReceived) and not self.status.done():
                    self.status.set_result(dict(got.headers)[b":status"])

    async def ask(port: int) -> bytes:
        config = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN, server_name="localhost")
        config.load_verify_locations(str(pki.ca))
        async with connect("127.0.0.1", port, configuration=config, create_protocol=Peer) as client:
            client.h3.send_headers(client._quic.get_next_available_stream_id(), request_headers(path), end_stream=True)
            client.transmit()
            async with asyncio.timeout(10):
                return await client.status

    with proxied(serve, form, up.url(), server={"tls": pki.server_tls(), "http3": True}) as srv:
        assert asyncio.run(ask(srv.server.addresses[0].port)) == b"400"
    assert not seen.requests


def test_a_path_that_is_not_utf8(serve, form, up, seen):
    """Latin-1 names of old servers go through as they are."""
    with proxied(serve, form, up.url()) as srv:
        raw_request(srv, b"GET /%C0/%C0.%E9/.%C0%C0/%c1a HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
    assert seen.last["target"] == "/%C0/%C0.%E9/.%C0%C0/%c1a"


def test_a_request_without_a_path_is_refused(serve, form, up, seen):
    def setup(app: Application) -> None:
        async def refuse(request: AsyncRequest, handler: Any) -> StreamResponse:
            return ProxyResponse(app_client, up.url())

        def refuse_sync(request: SyncRequest, handler: Any) -> StreamResponse:
            return ProxyResponse(app_client, up.url())

        app.middlewares.append(refuse_sync if form == "threaded" else refuse)  # no route matches "*"

    with (
        SyncClient(trust_env=False) as app_client,
        proxied(serve, form, up.url(), setup=setup) as srv,
    ):
        answer = raw_request(srv, b"OPTIONS * HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
    assert answer.startswith(b"HTTP/1.1 400 ")
    assert not seen.requests


def test_a_path_that_only_looks_like_the_requests(serve, form, up, seen):
    """Bytes that are no UTF-8 decode to the same text as others: the text given is sent."""

    def make(client: Any, request: Any) -> ProxyResponse:
        return ProxyResponse(client, up.url(), path="b")

    with proxied(serve, form, up.url(), make) as srv:
        raw_request(srv, b"GET /a%2Fxb HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
    assert seen.last["target"] == "/b"


def test_a_given_path_with_dot_segments_is_refused(serve, form, up, seen, browser):
    with proxied(serve, form, "", lambda c, r: ProxyResponse(c, up.url(), path="a/../../b")) as srv:
        assert browser.get(srv.url() + "/").status_code == 400
    with proxied(serve, form, "", lambda c, r: ProxyResponse(c, up.url(), path="\ud800")) as srv:
        assert browser.get(srv.url() + "/").status_code == 400
    assert not seen.requests


def test_many_slashes_take_no_quadratic_time(serve, up, seen):
    def make(client: Any, request: Any) -> ProxyResponse:
        return ProxyResponse(client, up.url(), path=request.match_info["path"][1:])

    with proxied(serve, "async", up.url(), make) as srv:
        start = time.monotonic()
        raw_request(srv, b"GET " + b"/" * 7000 + b"x HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        assert time.monotonic() - start < 2
    assert seen.last["target"].endswith("/x")


# ------------------------------------------------------------ failures
def test_unreachable_is_502(serve, form, refused_port, browser, caplog):
    with proxied(serve, form, f"http://127.0.0.1:{refused_port}") as srv, caplog.at_level(logging.WARNING):
        assert browser.post(srv.url() + "/secret", content=b"x").status_code == 502
    text = "\n".join(r.getMessage() for r in caplog.records if r.name == "wirehawk.web")
    assert f"http://127.0.0.1:{refused_port} failed: ConnectError" in text
    assert "secret" not in text


def test_protocol_error_is_502(serve, form, browser):
    def answer(conn: socket.socket) -> None:
        read_head(conn)
        conn.sendall(b"garbage\r\n\r\n")

    with raw_upstream(answer) as url, proxied(serve, form, url) as srv:
        assert browser.get(srv.url() + "/").status_code == 502


@pytest.mark.parametrize(("method", "status"), [("GET", 200), ("POST", 502)])
def test_a_pooled_connection_the_upstream_just_closed(serve, form, method, status, browser):
    """Only what is safe to repeat is sent again."""
    connections = []

    def answer(conn: socket.socket) -> None:
        connections.append(conn)
        read_head(conn)
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        if len(connections) == 1:
            read_head(conn)  # and close without an answer

    with raw_upstream(answer, connections=2) as url, proxied(serve, form, url) as srv:
        assert browser.get(srv.url() + "/").status_code == 200
        assert browser.request(method, srv.url() + "/").status_code == status
        if status == 502:
            assert browser.get(srv.url() + "/").status_code == 200


def test_a_malformed_body_is_400(serve, form):
    def answer(conn: socket.socket) -> None:
        while conn.recv(65536):
            pass

    with raw_upstream(answer) as url, proxied(serve, form, url, server=UNBUFFERED) as srv:
        address = srv.server.addresses[0]
        with socket.create_connection((address.host, address.port), timeout=10) as s:
            s.sendall(b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n")
            time.sleep(0.2)
            s.sendall(b"nonsense\r\n")
            assert s.recv(65536).startswith(b"HTTP/1.1 400 ")


def test_a_response_started_while_a_hook_ran(serve, up, browser):
    """Another response is out already: the upstream's is dropped, and its connection freed."""

    def setup(app: Application) -> None:
        async def hook(request: Any, response: StreamResponse) -> None:
            if isinstance(response, ProxyResponse):
                await AsyncStreamResponse().prepare(request)

        app.on_response_prepare.append(hook)

    with proxied(serve, "async", up.url(), setup=setup) as srv, pytest.raises(WirehawkError):
        browser.get(srv.url() + "/")


def test_cancelling_a_blocking_clients_request(serve, form, browser):
    """Leaving while a thread waits for the upstream: the late answer is closed, not leaked."""

    def answer(conn: socket.socket) -> None:
        read_head(conn)
        time.sleep(0.8)
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")

    with raw_upstream(answer) as url:
        with proxied(serve, form, url, server={"timeouts": ServerTimeouts(shutdown_grace=0.1)}) as srv:

            def call() -> None:
                with contextlib.suppress(WirehawkError):
                    browser.get(srv.url() + "/")

            thread = threading.Thread(target=call)
            thread.start()
            time.sleep(0.3)
        thread.join(5)
        assert not thread.is_alive()


def test_silence_is_504(serve, form, browser):
    def answer(conn: socket.socket) -> None:
        read_head(conn)
        conn.recv(1)

    make = lambda c, r: ProxyResponse(c, url, timeout=0.3)  # noqa: E731
    with raw_upstream(answer) as url, proxied(serve, form, url, make) as srv:
        start = time.monotonic()
        assert browser.get(srv.url() + "/").status_code == 504
        assert time.monotonic() - start < 5


@pytest.mark.parametrize(
    "head", [b"Content-Length: 100", b"Content-Length: 1000000", b"Transfer-Encoding: chunked"], ids=["s", "l", "c"]
)
def test_a_body_that_breaks_off_breaks_off(serve, form, head, browser, caplog):
    def answer(conn: socket.socket) -> None:
        read_head(conn)
        part = b"5\r\nhello\r\n" if b"chunked" in head else b"hello"
        conn.sendall(b"HTTP/1.1 200 OK\r\n" + head + b"\r\n\r\n" + part)
        time.sleep(0.1)

    with (
        raw_upstream(answer) as url,
        caplog.at_level(logging.WARNING),
        proxied(serve, form, url) as srv,
        pytest.raises(WirehawkError),
    ):
        browser.get(srv.url() + "/")
    assert any("failed" in r.getMessage() for r in caplog.records if r.name == "wirehawk.web")


def test_the_head_does_not_wait_for_a_small_body(serve, form, browser):
    """The head and the body mostly go out as one, but only if the body is there."""
    release = threading.Event()

    def answer(conn: socket.socket) -> None:
        read_head(conn)
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n")
        release.wait(5)
        conn.sendall(b"small")

    with raw_upstream(answer) as url, proxied(serve, form, url) as srv, browser.stream("GET", srv.url() + "/") as r:
        assert (r.status_code, r.headers["content-length"]) == (200, "5")
        release.set()
        assert r.read() == b"small"


def test_a_small_body_that_never_comes(serve, form):
    def answer(conn: socket.socket) -> None:
        read_head(conn)
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n")
        conn.recv(1)

    config = ClientConfig(trust_env=False, timeout=Timeout(read=0.3))
    with raw_upstream(answer) as url, proxied(serve, form, url, client=config) as srv:
        out = raw_request(srv, b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
    head, _, body = out.partition(b"\r\n\r\n")
    assert head.startswith(b"HTTP/1.1 200 ") and b"content-length: 5" in head.lower()
    assert body == b""


def test_an_invalid_header_frees_the_upstream(serve, form, browser):
    closed = threading.Event()

    def answer(conn: socket.socket) -> None:
        read_head(conn)
        conn.sendall(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nfirst\r\n")
        with contextlib.suppress(OSError):
            conn.recv(1)
        closed.set()

    with raw_upstream(answer) as url:

        def make(client: Any, request: Any) -> ProxyResponse:
            resp = ProxyResponse(client, url)
            resp.headers["X-Bad"] = "a\x00b"
            return resp

        with proxied(serve, form, url, make) as srv:
            r = browser.get(srv.url() + "/")
            assert (r.status_code, "x-bad" in r.headers) == (500, False)
            assert closed.wait(3)


class _Relaying:
    """An exchange and a body whose relay fails with ``error``."""

    def __init__(self, error: Exception) -> None:
        self.error = error
        self.cancelled = False

    def relay_sync(self, *args: Any) -> bool:
        raise self.error

    def relay(self, status: int, headers: Any, body: Any, bridge: Any, fut: asyncio.Future[bool], timeout: Any) -> bool:
        if not isinstance(self.error, WirehawkError):
            raise self.error  # before anything is sent
        fut.set_exception(self.error)
        return True

    def cancel(self) -> None:
        self.cancelled = True


@pytest.mark.parametrize("error", [ValueError("a header"), InvalidRequestError("a read")], ids=["header", "relay"])
@pytest.mark.parametrize("kind", ["async", "sync"])
async def test_an_error_of_the_relay_is_no_invalid_header(kind, error):
    """``InvalidRequestError`` is a ``ValueError`` too, but then the answer has begun."""
    fake: Any = _Relaying(error)
    channel: Any = AsyncChannel(fake, LoopBridge.current()) if kind == "async" else SyncChannel(fake)
    with pytest.raises(type(error)):
        result = channel.relay(200, [], fake)
        if kind == "async":
            await result
    begun = isinstance(error, WirehawkError)
    assert (channel.aborted, fake.cancelled) == (begun, not begun)


# After an early answer the caller has the response while the upload goes on.
@pytest.fixture
def early(serve: Any, pki: Any, seen: Seen) -> Iterator[Any]:
    """An upstream that answers before it has read the body, on every protocol."""
    app = Application()

    async def start(request: AsyncRequest, size: int) -> AsyncStreamResponse:
        resp = AsyncStreamResponse()
        await resp.prepare(request)
        for _ in range(size):
            await resp.write(pattern(MIB))
        await resp.write(b"first")
        return resp

    @app.post("/reads/{size}")
    async def reads(request: AsyncRequest) -> AsyncStreamResponse:
        resp = await start(request, int(request.match_info["size"]))
        n = 0
        async for chunk in request.iter_chunks():
            n += len(chunk)
        await resp.write(b"got %d" % n)
        return resp

    @app.post("/silent")
    async def silent(request: AsyncRequest) -> AsyncStreamResponse:
        resp = await start(request, 0)
        while not seen.release.is_set():
            await asyncio.sleep(0.02)
        return resp

    @app.post("/stuck")
    async def stuck(request: AsyncRequest) -> AsyncStreamResponse:
        await asyncio.sleep(0.3)  # until the upload can't go on
        return await silent(request)

    @app.post("/late")
    async def late(request: AsyncRequest) -> Response:
        return Response(text=f"got {len(await request.read())}")

    with serve(app, tls=pki.server_tls(), http3=True, **UNBUFFERED) as srv:
        yield srv
        seen.release.set()


@contextmanager
def uploading(
    serve: Any, form: str, up: Any, config: ClientConfig, path: str, length: int
) -> Iterator[tuple[socket.socket, Callable[[], bytes]]]:
    """A request through the proxy whose body is still to be sent, and a function that reads the answer."""

    def answer() -> bytes:
        data = bytearray()
        with contextlib.suppress(ConnectionResetError):
            while part := s.recv(MIB):
                data += part
        return bytes(data)

    options = {"limits": ServerLimits(inline_body_limit=0, max_body_size=1 << 30)}
    with proxied(serve, form, up.url(), client=config, server=options) as srv:
        address = srv.server.addresses[0]
        with socket.create_connection((address.host, address.port), timeout=10) as s:
            head = f"POST {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: {length}\r\n\r\n"
            s.sendall(head.encode())
            yield s, answer


@pytest.mark.parametrize("version", ["h1", "h2", "h3"])
def test_silence_after_an_early_answer(serve, form, pki, early, version):
    """The client may send on for as long as it likes: that doesn't excuse the upstream."""
    config = replace(protocol(pki, version), timeout=Timeout(read=0.4))
    with uploading(serve, form, early, config, "/silent", 1000) as (s, answer):
        start = time.monotonic()
        s.sendall(b"half")
        out = answer()
        assert time.monotonic() - start < 3
    assert b"first" in out
    assert not out.endswith(b"0\r\n\r\n")


@pytest.mark.parametrize(("read", "write"), [(0.5, 1.6), (1.6, 1.0)])
@pytest.mark.parametrize("version", ["h1", "h2", "h3"])
@pytest.mark.parametrize("path", ["/silent", "/stuck"])
def test_an_upstream_that_neither_reads_nor_speaks_after_an_early_answer(
    serve, form, pki, early, version, read, write, path
):
    """The upload is stuck in the middle of a chunk: the longer one of the two timeouts holds."""
    config = replace(protocol(pki, version), timeout=Timeout(read=read, write=write))
    size = 1 << 28

    def send() -> None:
        with contextlib.suppress(OSError):
            while True:
                s.sendall(b"x" * 65536)

    with uploading(serve, form, early, config, path, size) as (s, answer):
        sender = threading.Thread(target=send)
        sender.start()
        start = time.monotonic()
        out = answer()
        assert 1 < time.monotonic() - start < 5
        with contextlib.suppress(OSError):
            s.shutdown(socket.SHUT_RDWR)
        sender.join()
    assert b"first" in out
    assert not out.endswith(b"0\r\n\r\n")


@pytest.mark.parametrize("version", ["h1", "h2", "h3"])
def test_a_steady_upload_after_an_early_answer(serve, form, pki, early, version):
    config = replace(protocol(pki, version), timeout=Timeout(read=0.8, write=0.8))
    with uploading(serve, form, early, config, "/reads/0", 10) as (s, answer):
        for _ in range(10):  # two seconds in all, without a word from the upstream
            time.sleep(0.2)
            s.sendall(b"x")
        out = answer()
    assert b"got 10" in out and out.endswith(b"0\r\n\r\n")


@pytest.mark.parametrize("version", ["h1", "h2", "h3"])
def test_a_slow_upload_before_the_answer(serve, form, pki, early, version):
    config = replace(protocol(pki, version), timeout=Timeout(read=0.6, write=0.6))
    with uploading(serve, form, early, config, "/late", 2) as (s, answer):
        for _ in range(2):
            time.sleep(1.2)
            s.sendall(b"x")
        assert answer().endswith(b"got 2")


@pytest.mark.parametrize("version", ["h1", "h2", "h3"])
def test_a_client_that_neither_reads_nor_sends_after_an_early_answer(serve, form, pki, early, version):
    """The client holds the upstream back, which can't say anything: that is not its silence."""
    config = replace(protocol(pki, version), timeout=Timeout(read=0.4))
    with uploading(serve, form, early, config, "/reads/24", 4) as (s, answer):
        time.sleep(1.5)
        s.sendall(b"xxxx")
        out = answer()
    assert b"got 4" in out and out.endswith(b"0\r\n\r\n")
    assert len(out) > 24 * MIB


def test_a_silent_body_times_out(serve, form, up, browser):
    make = lambda c, r: ProxyResponse(c, up.url(), timeout=Timeout(read=0.3))  # noqa: E731
    with proxied(serve, form, "", make) as srv, pytest.raises(ConnectionClosedError):
        browser.get(srv.url() + "/ticks?quiet=1")


def test_too_large_bodies(serve, form, up, seen, browser):
    for size, chunked in [(2000, False), (200_000, False), (2000, True), (400_000, True)]:
        with proxied(serve, form, up.url(), route={"max_body_size": 1000}) as srv:
            content: Any = iter([b"x" * (size // 2)] * 2) if chunked else b"x" * size
            assert browser.post(srv.url() + "/", content=content).status_code == 413, (size, chunked)
    assert not seen.requests


def test_a_client_that_stops_sending_is_408(serve, form):
    cancelled = threading.Event()

    def answer(conn: socket.socket) -> None:
        while conn.recv(65536):
            pass
        cancelled.set()

    route = {"body_read_timeout": 0.3}
    with raw_upstream(answer) as url, proxied(serve, form, url, route=route, server=UNBUFFERED) as srv:
        address = srv.server.addresses[0]
        with socket.create_connection((address.host, address.port), timeout=10) as s:
            s.sendall(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 100000\r\n\r\n" + b"x" * 1000)
            assert s.recv(65536).startswith(b"HTTP/1.1 408 ")
            assert cancelled.wait(3)


def test_a_truncated_request_never_looks_complete(serve, form):
    """The client leaves in the middle of a chunked body: the upstream must not see its end."""
    received: list[bytes] = []
    done = threading.Event()

    def answer(conn: socket.socket) -> None:
        data = b""
        with contextlib.suppress(OSError):
            while part := conn.recv(65536):
                data += part
        received.append(data)
        done.set()

    with raw_upstream(answer) as url, proxied(serve, form, url) as srv:
        address = srv.server.addresses[0]
        with socket.create_connection((address.host, address.port), timeout=10) as s:
            s.sendall(b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n")
            time.sleep(0.3)
        assert done.wait(5)
    assert b"hello" in received[0]
    assert not received[0].endswith(b"0\r\n\r\n")


# ------------------------------------------------------------ a client that leaves
@pytest.mark.parametrize("version", ["h1", "h2", "h3"])
@pytest.mark.parametrize("body", [None, b"x" * 200_000], ids=["get", "post"])
def test_leaving_before_the_answer_cancels_the_upstream(serve, form, pki, version, body, caplog):
    waiting, closed = threading.Event(), threading.Event()

    def answer(conn: socket.socket) -> None:
        got = len(read_head(conn))
        while body is not None and got < len(body):
            got += len(conn.recv(65536))
        waiting.set()
        with contextlib.suppress(OSError):
            while conn.recv(65536):
                pass
        closed.set()

    tls = {"tls": pki.server_tls(), "http3": True}
    config = replace(protocol(pki, version), timeout=Timeout(read=1, write=1))
    with raw_upstream(answer) as url, proxied(serve, form, url, server=tls) as srv, caplog.at_level(logging.WARNING):
        with SyncClient(config=config) as c, pytest.raises(ReadTimeout):
            c.request("POST" if body else "GET", srv.url() + "/", content=body)
        assert waiting.is_set()
        assert closed.wait(3)
    assert not [r for r in caplog.records if r.name == "wirehawk.web" and r.levelno >= logging.WARNING]


@pytest.mark.parametrize("version", ["h1", "h2", "h3"])
@pytest.mark.parametrize("body", [b"", b"x" * 100, b"x" * 300_000], ids=["get", "small", "large"])
def test_leaving_after_the_application_read_the_body(serve, form, pki, version, body):
    waiting, closed = threading.Event(), threading.Event()

    def answer(conn: socket.socket) -> None:
        read_head(conn)
        waiting.set()
        with contextlib.suppress(OSError):
            while conn.recv(65536):
                pass
        closed.set()

    app = Application()
    client: Any = AsyncClient(trust_env=False) if form == "async" else SyncClient(trust_env=False)
    with raw_upstream(answer) as url:

        async def async_handler(request: AsyncRequest) -> StreamResponse:
            await request.read()
            return ProxyResponse(client, url, timeout=Timeout(read=None))

        def sync_handler(request: SyncRequest) -> StreamResponse:
            request.read()
            return ProxyResponse(client, url, timeout=Timeout(read=None))

        if form == "behind":
            app.middlewares.append(passing)
        app.route("*", "/")(async_handler if form == "async" else sync_handler)
        mode = ExecutionMode.THREADED if form == "threaded" else ExecutionMode.AUTO
        config = replace(protocol(pki, version), timeout=Timeout(read=0.5, write=0.5))
        with serve(app, mode=mode, tls=pki.server_tls(), http3=True, timeouts=ServerTimeouts(shutdown_grace=1)) as srv:
            with SyncClient(config=config) as c, pytest.raises(ReadTimeout):
                c.request("POST" if body else "GET", srv.url() + "/", content=body or None)
            assert waiting.is_set()
            assert closed.wait(3)
    client._close_pools()


@pytest.mark.parametrize("quiet", ["", "?quiet=1"], ids=["busy", "quiet"])
def test_leaving_a_stream_cancels_the_upstream(serve, form, quiet, browser):
    """Also while the upstream is silent, when no write would notice."""
    closed = threading.Event()

    def answer(conn: socket.socket) -> None:
        read_head(conn)
        conn.sendall(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nfirst\r\n")
        conn.settimeout(0.01)
        while True:
            try:
                if not conn.recv(100):
                    break
            except TimeoutError:
                if not quiet:
                    conn.sendall(b"1\r\n.\r\n")
            except OSError:
                break
        closed.set()

    with raw_upstream(answer) as url, proxied(serve, form, url) as srv:
        address = srv.server.addresses[0]
        with socket.create_connection((address.host, address.port), timeout=10) as s:
            s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            assert b"first" in s.recv(65536) + s.recv(65536) if not quiet else s.recv(65536)
        assert closed.wait(3)


def test_keep_alive_and_pipelining_survive_the_watch(serve, form, up, seen):
    """While a request is passed on the connection is read for its end: the next request must not get lost."""
    with proxied(serve, form, up.url()) as srv:
        address = srv.server.addresses[0]
        with socket.create_connection((address.host, address.port), timeout=10) as s:
            for n in range(5):
                s.sendall(f"GET /k{n} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
                data = b""
                while not data.endswith(b"hello"):
                    data += s.recv(65536)
            burst = b"".join(
                f"POST /p{n} HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\np{n}".encode() for n in range(5)
            )
            s.sendall(burst[:300])
            time.sleep(0.05)
            s.sendall(burst[300:] + b"GET /end HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            data = b""
            while part := s.recv(65536):
                data += part
    assert data.count(b"HTTP/1.1 200") == 6
    assert [r["target"] for r in seen.requests] == [f"/k{n}" for n in range(5)] + [f"/p{n}" for n in range(5)] + [
        "/end"
    ]
    assert [r["body"] for r in seen.requests[5:10]] == [f"p{n}".encode() for n in range(5)]


# ------------------------------------------------------------ the rest of the server
def test_hooks_see_the_upstreams_head(serve, form, up, browser):
    statuses = []

    def setup(app: Application) -> None:
        def hook(request: Any, response: StreamResponse) -> None:
            statuses.append((response.status, response.headers["x-up"]))
            response.headers["X-Hook"] = "1"
            del response.headers["x-up"]

        app.on_response_prepare.append(hook)

    with proxied(serve, form, up.url(), setup=setup) as srv:
        r = browser.get(srv.url() + "/")
    assert statuses == [(200, "1")]
    assert r.headers["x-hook"] == "1"
    assert "x-up" not in r.headers


def test_a_failing_hook_is_a_500_and_frees_the_connection(serve, form, up, seen, browser):
    def setup(app: Application) -> None:
        def hook(request: Any, response: StreamResponse) -> None:
            if isinstance(response, ProxyResponse):
                raise ZeroDivisionError

        app.on_response_prepare.append(hook)

    limited = ClientConfig(trust_env=False, timeout=Timeout(pool=1, read=5))
    with proxied(serve, form, up.url(), setup=setup, client=limited) as srv:
        for _ in range(3):
            assert browser.get(srv.url() + "/big").status_code == 500


def test_compression_leaves_it_alone(serve, form, up, browser):
    config = {"compression": CompressionConfig(enabled=True, min_size=1)}
    with proxied(serve, form, up.url(), server=config) as srv:
        r = browser.post(srv.url() + "/", content=b"a" * 5000, headers={"Accept-Encoding": "gzip"})
    assert "content-encoding" not in r.headers
    assert r.content == b"a" * 5000


def test_a_body_the_application_read_is_sent_on(serve, form, up, seen, browser):
    app = Application()
    client: Any = AsyncClient(trust_env=False) if form == "async" else SyncClient(trust_env=False)

    async def async_handler(request: AsyncRequest) -> StreamResponse:
        await request.read()
        return ProxyResponse(client, up.url())

    def sync_handler(request: SyncRequest) -> StreamResponse:
        request.read()
        return ProxyResponse(client, up.url())

    if form == "behind":
        app.middlewares.append(passing)
    app.route("*", "/")(async_handler if form == "async" else sync_handler)
    mode = ExecutionMode.THREADED if form == "threaded" else ExecutionMode.AUTO
    with serve(app, mode=mode) as srv:
        for body in (b"abc", b"x" * 300_000, b""):
            browser.post(srv.url() + "/", content=body)
            assert seen.last["body"] == body
            assert names(seen.last["headers"])["content-length"] == [str(len(body))]
        browser.get(srv.url() + "/")
        assert "content-length" not in names(seen.last["headers"])
    client._close_pools()


def test_a_partly_read_body_is_refused(serve, form, up, seen, browser, caplog):
    app = Application()
    client: Any = AsyncClient(trust_env=False) if form == "async" else SyncClient(trust_env=False)

    async def async_handler(request: AsyncRequest) -> StreamResponse:
        await request.content.read(1)
        if request.query:
            await request.read()
        return ProxyResponse(client, up.url())

    def sync_handler(request: SyncRequest) -> StreamResponse:
        request.content.read(1)
        if request.query:
            request.read()
        return ProxyResponse(client, up.url())

    if form == "behind":
        app.middlewares.append(passing)
    app.post("/")(async_handler if form == "async" else sync_handler)
    mode = ExecutionMode.THREADED if form == "threaded" else ExecutionMode.AUTO
    with serve(app, mode=mode) as srv:
        for query in ("", "?rest=1"):
            for content in (b"abc", iter([b"abc"]), iter([b"abc"] * 3)):  # with a Content-Length, and chunked
                assert browser.post(srv.url() + "/" + query, content=content).status_code == 500
    assert caplog.text.count("RuntimeError: a ProxyResponse cannot pass on a partly read body") == 6
    assert not seen.requests
    client._close_pools()


@pytest.mark.parametrize("sync_login", [False, True], ids=["async-login", "def-login"])
@pytest.mark.parametrize("sync", [False, True], ids=["async", "def"])
@pytest.mark.parametrize("part", [False, True], ids=["whole", "part"])
async def test_a_body_that_a_login_read(serve, up, seen, caplog, sync_login, sync, part):
    """Refused also if the handler's form of the request has read nothing itself."""

    def verify(request: SyncRequest) -> str:
        if part:
            request.content.read(1)
        request.read()
        return "ann"

    async def verify_async(request: AsyncRequest) -> str:
        if part:
            await request.content.read(1)
        await request.read()
        return "ann"

    login: Any = verify if sync_login else verify_async
    app = Application(auth=AuthConfig(principal=RequestKey("user", str), verify=login, challenges=["Test"]))
    client: Any = SyncClient(trust_env=False) if sync else AsyncClient(trust_env=False)
    app.post("/")(handler_for("sync" if sync else "async", client, lambda c, request: ProxyResponse(c, up.url())))

    async def chunked():
        yield b"abc"
        yield b"def"

    with serve(app) as srv:
        async with AsyncClient(trust_env=False) as browser:
            for content in (b"abcdef", chunked()):
                r = await browser.post(srv.url(), content=content)
                assert r.status_code == (500 if part else 200)
    assert [r["body"] for r in seen.requests] == ([] if part else [b"abcdef"] * 2)
    client._close_pools()


async def test_a_body_read_whole_after_a_read_that_failed_is_passed_on(serve, up, caplog):
    """A read that timed out gives back what it had taken."""
    async with AsyncClient(trust_env=False) as client:
        app = Application()

        @app.post("/")
        async def handler(request: AsyncRequest) -> StreamResponse:
            with pytest.raises(TimeoutError):
                await asyncio.wait_for(request.content.readexactly(6), 0.1)
            assert await request.read() == b"abcdef"
            return ProxyResponse(client, up.url())

        async def content():
            yield b"abc"
            await asyncio.sleep(0.3)
            yield b"def"

        with serve(app) as srv:
            assert (await client.post(srv.url(), content=content())).status_code == 200
    assert not caplog.records


def test_access_log(serve, form, up, browser, caplog):
    logged = {"access_log": AccessLogConfig(enabled=True)}
    with caplog.at_level(logging.INFO, "wirehawk.access"), proxied(serve, form, up.url(), server=logged) as srv:
        browser.post(srv.url() + "/logged", content=b"x")
        with browser.stream("GET", srv.url() + "/ticks?quiet=1") as r:
            next(r.iter_bytes())
        deadline = time.monotonic() + 5
        while "ticks" not in caplog.text and time.monotonic() < deadline:
            time.sleep(0.02)
    lines = [r.getMessage() for r in caplog.records if r.name == "wirehawk.access"]
    assert any("/logged" in line and "200" in line for line in lines)
    assert any("/ticks" in line and "aborted" in line for line in lines)


def test_one_response_answers_one_request(serve, form, up, browser):
    kept: list[ProxyResponse] = []

    def make(client: Any, request: Any) -> ProxyResponse:
        if not kept:
            kept.append(ProxyResponse(client, up.url()))
        return kept[0]

    with proxied(serve, form, "", make) as srv:
        assert [browser.get(srv.url() + "/").status_code for _ in range(2)] == [200, 500]


def test_an_async_client_in_a_def_handler(serve, up, browser, caplog):
    client = AsyncClient(trust_env=False)
    with proxied(serve, "sync", "", lambda c, r: ProxyResponse(client, up.url())) as srv:
        assert browser.get(srv.url() + "/").status_code == 500
    assert "needs a SyncClient" in caplog.text


def test_a_sync_client_in_an_async_handler(serve, up, browser):
    with SyncClient(trust_env=False) as client:
        with proxied(serve, "async", "", lambda c, r: ProxyResponse(client, up.url())) as srv:
            assert browser.post(srv.url() + "/", content=b"x").content == b"x"


@pytest.mark.parametrize("path", ["/", "/ticks?quiet=1"], ids=["head", "body"])
def test_stopping_the_server_ends_it(serve, form, path, up, seen, browser):
    """Shutdown past its grace period cancels what is passed on, wherever it is."""
    gone = threading.Event()

    def answer(conn: socket.socket) -> None:
        read_head(conn)
        if path != "/":
            conn.sendall(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nfirst\r\n")
        seen.started.set()
        with contextlib.suppress(OSError):
            conn.recv(1)
        gone.set()

    timeouts = {"timeouts": ServerTimeouts(shutdown_grace=0.2)}
    with raw_upstream(answer) as url:
        with proxied(serve, form, url, server=timeouts) as srv:

            def call() -> None:
                with contextlib.suppress(WirehawkError):
                    browser.get(srv.url() + path)

            thread = threading.Thread(target=call)
            thread.start()
            assert seen.started.wait(5)
            start = time.monotonic()
        assert time.monotonic() - start < 5
        thread.join(5)
        assert not thread.is_alive()
        assert gone.wait(3)


def test_mocks_answer(serve, form, browser):
    """An intercepted request never reaches the network, and its body is there to match."""
    with MockRouter() as mock:
        mock.post("http://addon.test/x", callback=lambda req: MockResponse(201, content=req.content[::-1]))
        mock.get("http://addon.test/x", chunks=[b"a", b"b"])
        mock.get("http://addon.test/fail", exc=ReadTimeout("no"))
        mock.head("http://addon.test/x", headers={"X-H": "1"})
        with proxied(serve, form, "http://addon.test") as srv:
            r = browser.post(srv.url() + "/x", content=b"abc")
            assert (r.status_code, r.content) == (201, b"cba")
            assert browser.get(srv.url() + "/x").content == b"ab"
            assert browser.get(srv.url() + "/fail").status_code == 504
            assert browser.head(srv.url() + "/x").headers["x-h"] == "1"


@pytest.mark.parametrize("allowed", [True, False])
def test_address_filter_applies(serve, form, up, browser, allowed):
    config = ClientConfig(trust_env=False, address_filter=lambda host, ip, port: allowed)
    with proxied(serve, form, up.url(), client=config) as srv:
        assert browser.get(srv.url() + "/").status_code == (200 if allowed else 502)


TRAIL: ContextVar[tuple[str, ...]] = ContextVar("trail", default=())


def mark(step: str) -> None:
    TRAIL.set((*TRAIL.get(), step))


def with_trail(form: str, url: str, allowed: bool = True) -> tuple[Any, ClientConfig, Any, list[tuple[str, ...]]]:
    """What a handler, the client's callbacks and a hook set in a context variable, one after the other.

    Returns ``make``, ``client`` and ``setup`` for :func:`proxied`, and what the hook finds.
    """
    found: list[tuple[str, ...]] = []

    def resolver(host: str, port: int) -> list[str]:
        mark("resolver")
        return ["127.0.0.1"]

    def only_known(host: str, address: Any, port: int) -> bool:
        mark("filter")
        return allowed and TRAIL.get()[0] == "handler"

    def make(client: Any, request: Any) -> ProxyResponse:
        mark("handler")
        return ProxyResponse(client, url.replace("127.0.0.1", "up.test"))

    def hook(request: Any, response: StreamResponse) -> None:
        found.append(TRAIL.get())

    config = ClientConfig(trust_env=False, resolver=resolver, address_filter=only_known)
    return make, config, lambda app: app.on_response_prepare.append(hook), found


def test_the_clients_callbacks_see_the_context_variables(serve, form, up, browser):
    """Those of the request, such as its tenant; and what they set is there afterwards."""
    make, client, setup, found = with_trail(form, up.url())
    with proxied(serve, form, up.url(), make, client=client, setup=setup) as srv:
        assert [browser.get(srv.url() + "/").status_code for _ in range(2)] == [200, 200]
    assert found == [("handler", "resolver", "filter")] * 2


def test_what_the_clients_callbacks_set_before_they_refuse(serve, form, up, browser):
    make, client, setup, found = with_trail(form, up.url(), allowed=False)
    with proxied(serve, form, up.url(), make, client=client, setup=setup) as srv:
        assert browser.get(srv.url() + "/").status_code == 502
    assert found == [("handler", "resolver", "filter")]


def test_many_at_once(serve, form, up, browser):
    """Concurrent uploads and downloads keep their bytes apart."""
    with proxied(serve, form, up.url()) as srv:
        failures: list[object] = []

        def work(n: int) -> None:
            body = bytes([n]) * (50_000 + n * 1000)
            for _ in range(15):
                got = browser.post(srv.url() + "/", content=body).content
                if got != body:
                    failures.append((n, len(got)))

        threads = [threading.Thread(target=work, args=(n,)) for n in range(12)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(30)
        assert not any(t.is_alive() for t in threads)
        assert not failures


def test_nothing_is_left_behind(serve, form, up, browser):
    """Finished exchanges are freed by reference counting alone."""
    with proxied(serve, form, up.url()) as srv:
        browser.get(srv.url() + "/")
        gc.collect()
        gc.disable()
        try:
            for _ in range(20):
                browser.post(srv.url() + "/", content=b"x" * 100_000)
            time.sleep(0.1)
            assert sum(isinstance(o, ProxyResponse) for o in gc.get_objects()) <= 1
        finally:
            gc.enable()


# ------------------------------------------------------------ arguments
@pytest.mark.parametrize(
    ("kwargs", "error"),
    [
        ({"client": object()}, TypeError),
        ({"url": "/relative"}, ValueError),
        ({"url": "ftp://x/"}, ValueError),
        ({"url": "http://u:p@x/"}, ValueError),
        ({"url": "http://x/?"}, None),
        ({"url": "http://x/?q=1"}, ValueError),
        ({"url": "http://x/#f"}, ValueError),
        ({"path": b"x"}, TypeError),
        ({"set_headers": {"a b": "x"}}, ValueError),
        ({"set_headers": {"X": "a\r\nb"}}, ValueError),
        ({"set_headers": {"Content-Length": "1"}}, ValueError),
        ({"set_headers": {"transfer_encoding": "x"}}, ValueError),
        ({"remove_headers": "Cookie"}, TypeError),
        ({"remove_headers": ["a b"]}, ValueError),
        ({"timeout": None}, None),
        ({"timeout": Timeout(read=None)}, None),
    ],
)
def test_arguments(kwargs, error):
    with SyncClient(trust_env=False) as client:
        args = {"client": client, "url": "http://x/", **kwargs}
        with pytest.raises(error) if error else contextlib.nullcontext():
            ProxyResponse(args.pop("client"), args.pop("url"), **args)


@pytest.mark.parametrize("server", [UNBUFFERED, None], ids=["streamed", "whole"])
def test_a_retried_connect_sends_the_body(serve, form, up, browser, server):
    """The body isn't lost with the attempt that failed."""
    attempts: list[str] = []

    def resolver(host: str, port: int) -> list[str]:
        attempts.append(host)
        return ["::1"] if len(attempts) == 1 else ["127.0.0.1"]  # refused, then the upstream

    config = ClientConfig(
        trust_env=False,
        resolver=resolver,
        retries=RetryConfig(connect_retries=1, backoff_factor=0),
        timeout=Timeout(5, total=5),
    )
    body = b"hello" * 2000
    with proxied(serve, form, up.url().replace("127.0.0.1", "up.test"), client=config, server=server) as srv:
        r = browser.post(srv.url() + "/x", content=body)
    assert len(attempts) == 2
    assert (r.status_code, r.content) == (200, body)
