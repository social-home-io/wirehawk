"""``request.raw_headers`` and ``request.local_address``, in both forms and over every HTTP version."""

from __future__ import annotations

import socket
import sys
import tempfile
import threading
from contextlib import nullcontext
from typing import Any

import pytest
from wirehawk.client import ClientConfig, HTTPVersion, SyncClient
from wirehawk.http import Address, Headers
from wirehawk.testing import make_mocked_async_request, make_mocked_sync_request
from wirehawk.web import (
    AdoptedListenConfig,
    Application,
    AsyncRequest,
    ExecutionConfig,
    ExecutionMode,
    HTTPBadRequest,
    ListenConfig,
    Listener,
    ListenerKind,
    Request,
    Response,
    ServerConfig,
    SyncRequest,
    SyncServer,
    SyncView,
    UnixListenConfig,
)
from wirehawk.web._dispatch import _sync_view

WAIT = 5.0
FORMS = ["async", "def", "threaded"]
VERSIONS = ["h1", "h2", "h3"]
MOCKS = [make_mocked_async_request, make_mocked_sync_request]


class Seen:
    def __init__(self) -> None:
        self.raw: list[list[tuple[bytes, bytes]]] = []
        self.local: list[Address | None] = []

    def note(self, request: Request) -> Response:
        self.raw.append(request.raw_headers)
        self.local.append(request.local_address)
        assert request.raw_headers == [
            (n.lower().encode("latin-1"), v.encode("latin-1")) for n, v in request.headers.raw()
        ]
        return Response(text="fine")


def application(form: str, seen: Seen) -> Application:
    app = Application()
    if form == "async":

        async def handler(request: AsyncRequest) -> Response:
            return seen.note(request)

        app.get("/")(handler)
    else:

        def sync_handler(request: SyncRequest) -> Response:
            return seen.note(request)

        app.get("/")(sync_handler)
    return app


def mode(form: str) -> ExecutionMode:
    return ExecutionMode.THREADED if form == "threaded" else ExecutionMode.AUTO


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("form", FORMS)
def test_over_every_version(serve: Any, pki: Any, form: str, version: str) -> None:
    seen = Seen()
    h3 = version == "h3"
    versions = {"h1": HTTPVersion.HTTP_1_1, "h2": HTTPVersion.HTTP_2, "h3": HTTPVersion.HTTP_3}
    config = ClientConfig(trust_env=False, tls=pki.client_tls(), http3=h3, http_version=versions[version])
    server = serve(application(form, seen), tls=pki.server_tls() if h3 else None, http3=h3, mode=mode(form))
    with server as srv, SyncClient(config=config) as c:
        for _ in range(2):  # the second one on the same connection
            assert c.get(srv.url(), headers=Headers([("X-Two", "b"), ("X-Two", "a")])).text == "fine"
        port = srv.server.addresses[0].port
    assert seen.local == [Address("127.0.0.1", port)] * 2
    for raw in seen.raw:
        assert [value for name, value in raw if name == b"x-two"] == [b"b", b"a"]


def test_bytes_arrive_as_sent(serve: Any) -> None:
    seen = Seen()
    with (
        serve(application("async", seen)) as srv,
        socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), timeout=WAIT) as sock,
    ):
        sock.sendall(b"GET / HTTP/1.1\r\nHost: x\r\nX-MiXed: Caf\xc3\xa9 \xff\r\nX-Empty:\r\n\r\n")
        assert sock.recv(4096).endswith(b"fine")
    assert seen.raw == [[(b"host", b"x"), (b"x-mixed", b"Caf\xc3\xa9 \xff"), (b"x-empty", b"")]]


@pytest.mark.parametrize("form", FORMS)
def test_no_local_address_without_an_ip_listener(form: str) -> None:
    seen = Seen()
    server = SyncServer(
        application(form, seen),
        ServerConfig(listen=[ListenConfig(host="127.0.0.1", port=0)], execution=ExecutionConfig(mode=mode(form))),
    )
    request = b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
    server.start()
    try:
        # Not in tmp_path: the path of a socket has to be short.
        with tempfile.TemporaryDirectory() as folder, socket.socket(socket.AF_UNIX) as sock:
            server.start_unix_listener(UnixListenConfig(path=f"{folder}/s"))
            sock.settimeout(WAIT)
            sock.connect(f"{folder}/s")
            sock.sendall(request)
            assert sock.recv(4096)
        adopted = server.start_adopted_listener(AdoptedListenConfig(name="cloud"))
        ours, theirs = socket.socketpair()
        with ours:
            server.adopt_connection(adopted, theirs, remote_address="203.0.113.7")
            ours.settimeout(WAIT)
            ours.sendall(request)
            assert ours.recv(4096)
    finally:
        server.stop()
    assert seen.local == [None, None]


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("host", ["0.0.0.0", "::", ""])
def test_a_listener_for_all_interfaces(pki: Any, version: str, host: str) -> None:
    seen = Seen()
    listen = ListenConfig(host=host, port=0, tls=pki.server_tls(), http3=version == "h3")
    versions = {"h1": HTTPVersion.HTTP_1_1, "h2": HTTPVersion.HTTP_2, "h3": HTTPVersion.HTTP_3}
    config = ClientConfig(trust_env=False, tls=pki.client_tls(), http3=version == "h3", http_version=versions[version])
    server = SyncServer(application("async", seen), ServerConfig(listen=[listen]))
    server.start()
    try:
        port = server.addresses[0].port
        with SyncClient(config=config) as c:
            assert c.get(f"https://127.0.0.1:{port}/").text == "fine"
    finally:
        server.stop()
    (local,) = seen.local
    if version == "h3" and sys.platform != "linux":
        assert local is None
    else:
        assert local is not None
        assert (local.host.removeprefix("::ffff:"), local.port) == ("127.0.0.1", port)


@pytest.mark.parametrize("make", MOCKS)
def test_changed_headers(make: Any) -> None:
    request = make("GET", "/", {"X-Remote-User": "root", "X-Other": "1"})
    del request.headers["X-Remote-User"]
    request.headers["X-Verified"] = "ada"
    assert request.raw_headers == [(b"x-other", b"1"), (b"x-verified", b"ada")]


@pytest.mark.parametrize("make", MOCKS)
def test_mocked_requests(make: Any) -> None:
    request = make("GET", "/", [("X-One", "Caf\u00e9"), ("x-one", "2")])
    assert request.raw_headers == [(b"x-one", b"Caf\xe9"), (b"x-one", b"2")]
    request.raw_headers.clear()
    assert len(request.raw_headers) == 2  # a new list each time
    assert request.local_address == Address("127.0.0.1", 80)
    assert make("GET", "/", scheme="https").local_address == Address("127.0.0.1", 443)
    for listener in (Listener(kind=ListenerKind.UNIX, path="/run/x"), Listener(kind=ListenerKind.ADOPTED, name="x")):
        assert make("GET", "/", listener=listener).local_address is None


# ------------------------------------------------------------ headers changed by a middleware
def reply(request: Request) -> Response:
    """What the handler sees, in every way it can look."""
    raw = dict(request.raw_headers)
    assert (b"x-remote-user" in raw) is ("x-remote-user" in request.headers)
    request.headers["X-Handler"] = "was here"
    return Response(text=f"{request.headers.get('X-Remote-User')} {request.headers.get('X-Verified-User')}")


@pytest.mark.parametrize("looked", [False, True])
@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("kind", ["async", "def", "view"])
def test_every_handler_sees_headers_changed_by_an_async_middleware(
    serve: Any, pki: Any, kind: str, version: str, looked: bool
) -> None:
    """Also a ``def`` handler: a middleware that removes what a client must not claim protects it as well."""
    after: list[str | None] = []

    async def verify(request: AsyncRequest, handler: Any) -> Any:
        if looked:
            assert request.raw_headers
        del request.headers["X-Remote-User"]
        request.headers["X-Verified-User"] = "ada"
        response = await handler(request)
        after.append(request.headers.get("X-Handler"))
        return response

    app = Application(middlewares=[verify])
    if kind == "async":

        async def handler(request: AsyncRequest) -> Response:
            return reply(request)

        app.get("/")(handler)
    elif kind == "def":

        def sync_handler(request: SyncRequest) -> Response:
            return reply(request)

        app.get("/")(sync_handler)
    else:

        class Page(SyncView):
            def get(self) -> Response:
                return reply(self.request)

        app.add_route("*", "/", Page)
    h3 = version == "h3"
    versions = {"h1": HTTPVersion.HTTP_1_1, "h2": HTTPVersion.HTTP_2, "h3": HTTPVersion.HTTP_3}
    config = ClientConfig(trust_env=False, tls=pki.client_tls(), http3=h3, http_version=versions[version])
    server = serve(app, tls=pki.server_tls() if h3 else None, http3=h3)
    with server as srv, SyncClient(config=config) as c:
        assert c.get(srv.url(), headers={"X-Remote-User": "root"}).text == "None ada"
    assert after == ["was here"]


def test_a_def_handler_and_its_async_middleware_share_the_headers(serve: Any) -> None:
    """Nobody has looked at them before the handler does."""
    after: list[str | None] = []

    async def look(request: AsyncRequest, handler: Any) -> Any:
        response = await handler(request)
        after.append(request.headers.get("X-Handler"))
        assert (b"x-handler", b"was here") in request.raw_headers
        return response

    app = Application(middlewares=[look])

    @app.get("/")
    def handler(request: SyncRequest) -> Response:
        return reply(request)

    with serve(app) as srv, SyncClient() as c:
        assert c.get(srv.url()).text == "None None"
    assert after == ["was here"]


@pytest.mark.parametrize("make", MOCKS)
def test_the_public_scheme_needs_no_host(make: Any) -> None:
    def scheme(config: ServerConfig, *headers: tuple[str, str]) -> str:
        request = make("GET", "/", [("Host", ""), *headers], app=Application(config=config))
        with pytest.raises(HTTPBadRequest) if config.public_origin is None else nullcontext():
            assert request.public_url
        return str(request.public_scheme)

    proxied = ServerConfig(trusted_proxies=["127.0.0.1"], forwarded_origin=True)
    assert scheme(ServerConfig()) == "http"
    assert scheme(proxied) == "http"
    assert scheme(proxied, ("X-Forwarded-Proto", "https")) == "https"
    assert scheme(ServerConfig(public_origin="https://shop.example")) == "https"
    with pytest.raises(HTTPBadRequest):
        scheme(proxied, ("X-Forwarded-Proto", "gopher"))


@pytest.mark.parametrize("kind", ["async", "def"])
def test_every_handler_sees_cookies_changed_by_an_async_middleware(serve: Any, kind: str) -> None:
    """Also if the middleware had read the cookies before."""
    after: list[dict[str, str]] = []

    async def verify(request: AsyncRequest, handler: Any) -> Any:
        assert request.cookies == {"role": "admin"}
        assert request.cookies is request.cookies  # parsed once
        del request.headers["Cookie"]
        response = await handler(request)
        after.append(dict(request.cookies))
        return response

    def look(request: Request) -> Response:
        before = dict(request.cookies)
        request.headers["Cookie"] = "lang=en"
        return Response(text=f"{before} {dict(request.cookies)}")

    app = Application(middlewares=[verify])
    if kind == "async":

        async def handler(request: AsyncRequest) -> Response:
            return look(request)

        app.get("/")(handler)
    else:

        def sync_handler(request: SyncRequest) -> Response:
            return look(request)

        app.get("/")(sync_handler)
    with serve(app) as srv, SyncClient() as c:
        assert c.get(srv.url(), headers={"Cookie": "role=admin"}).text == "{} {'lang': 'en'}"
    assert after == [{"lang": "en"}]


@pytest.mark.parametrize("first", ["origin", "view"])
def test_two_threads_that_read_the_headers_first_get_the_same(monkeypatch: pytest.MonkeyPatch, first: str) -> None:
    """A middleware that gave up on a ``def`` handler runs next to it."""
    origin = make_mocked_async_request("GET", "/", headers={"X-Remote-User": "root"})
    view = _sync_view(origin)
    one, other = (origin, view) if first == "origin" else (view, origin)
    make = Headers._from_list
    seen: list[Headers] = []

    def interrupted(fields: Any) -> Headers:
        monkeypatch.setattr(Headers, "_from_list", make)
        thread = threading.Thread(target=lambda: seen.append(other.headers))
        thread.start()
        thread.join()
        return make(fields)

    monkeypatch.setattr(Headers, "_from_list", interrupted)
    assert one.headers is seen[0]
    assert origin.headers is view.headers


def test_raw_headers_of_the_view_follow_the_middleware() -> None:
    origin = make_mocked_async_request("GET", "/", headers={"X-Remote-User": "root"})
    view = _sync_view(origin)
    del origin.headers["X-Remote-User"]  # the view has not looked at its headers yet
    assert b"x-remote-user" not in dict(view.raw_headers)


@pytest.mark.parametrize("looked", [False, True])
@pytest.mark.parametrize("kind", ["async", "def"])
def test_host_and_url_are_those_that_the_client_sent(serve: Any, kind: str, looked: bool) -> None:
    """Whatever a middleware makes of the ``Host`` header, and whether anybody looked before."""

    async def rewrite(request: AsyncRequest, handler: Any) -> Any:
        if looked:
            assert request.url.host == "sent.example"
        request.headers["Host"] = "changed.example"
        return await handler(request)

    def look(request: Request) -> Response:
        return Response(text=f"{request.headers['Host']} {request.host} {request.url.host} {request.public_url.host}")

    app = Application(middlewares=[rewrite])
    if kind == "async":

        async def handler(request: AsyncRequest) -> Response:
            return look(request)

        app.get("/")(handler)
    else:

        def sync_handler(request: SyncRequest) -> Response:
            return look(request)

        app.get("/")(sync_handler)
    with serve(app) as srv, SyncClient() as c:
        text = c.get(srv.url(), headers={"Host": "sent.example"}).text
    assert text == "changed.example sent.example sent.example sent.example"


def test_host_and_url_are_those_that_the_client_sent_in_threaded_mode(serve: Any) -> None:
    def rewrite(request: SyncRequest, handler: Any) -> Any:
        request.headers["Host"] = "changed.example"
        return handler(request)

    app = Application(middlewares=[rewrite])

    @app.get("/")
    def handler(request: SyncRequest) -> Response:
        return Response(text=f"{request.headers['Host']} {request.host} {request.url.host}")

    with serve(app, mode=ExecutionMode.THREADED) as srv, SyncClient() as c:
        text = c.get(srv.url(), headers={"Host": "sent.example"}).text
    assert text == "changed.example sent.example sent.example"
