"""``wirehawk.asgi``: HTTP requests of ASGI applications, and what the application is told."""

from __future__ import annotations

import ast
import asyncio
import logging
import socket
import tempfile
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
import wirehawk.asgi
from wirehawk.asgi import ASGIConfig, Lifespan, Message, Receive, Scope, Send, mount_asgi
from wirehawk.client import ClientConfig, HTTPVersion, SyncClient
from wirehawk.exceptions import WirehawkError
from wirehawk.web import (
    AccessLogConfig,
    Application,
    AsyncMiddleware,
    AsyncRequest,
    AsyncServer,
    ClientDisconnect,
    ExecutionConfig,
    ExecutionMode,
    ListenConfig,
    Response,
    ServerConfig,
    ServerLimits,
    StreamResponse,
    SyncServer,
    UnixListenConfig,
)

WAIT = 5.0
VERSIONS = ["h1", "h2", "h3"]
OFF = ASGIConfig(lifespan=Lifespan.OFF)
TEXT = [(b"content-type", b"text/plain")]


class Seen:
    """What an application saw and did."""

    def __init__(self) -> None:
        self.scope: Scope = {}
        self.messages: list[Message] = []
        self.errors: list[BaseException] = []
        self.over = threading.Event()


async def answer(send: Send, body: bytes = b"fine", status: int = 200, headers: Any = TEXT) -> None:
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": body})


def recording(seen: Seen, then: Callable[[Scope, Receive, Send], Any] | None = None) -> Any:
    """An application that notes its scope, reads the body and answers, or goes on with ``then``."""

    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        seen.scope = scope
        try:
            if then is not None:
                await then(scope, receive, send)
                return
            while True:
                message = await receive()
                seen.messages.append(message)
                if not message.get("more_body"):
                    break
            await answer(send)
        except BaseException as exc:
            seen.errors.append(exc)
            raise
        finally:
            seen.over.set()

    return app


def mounted(asgi_app: Any, path: str = "/", **options: Any) -> Application:
    app = Application()
    mount_asgi(app, asgi_app, path, config=options.pop("asgi", OFF), **options)
    return app


def start(serve: Any, pki: Any, app: Application, version: str = "h1", **config: Any) -> Any:
    h3 = version == "h3"
    config.setdefault("access_log", AccessLogConfig(enabled=True))
    return serve(app, tls=pki.server_tls() if h3 else None, http3=h3, **config)


def client(pki: Any, version: str = "h1") -> SyncClient:
    versions = {"h1": HTTPVersion.HTTP_1_1, "h2": HTTPVersion.HTTP_2, "h3": HTTPVersion.HTTP_3}
    return SyncClient(
        config=ClientConfig(
            trust_env=False, tls=pki.client_tls(), http3=version == "h3", http_version=versions[version]
        )
    )


def connect(srv: Any) -> socket.socket:
    return socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), timeout=WAIT)


def exchange(srv: Any, request: bytes) -> bytes:
    """What the server sends until it closes the connection (the request has to ask for that)."""
    with connect(srv) as sock:
        sock.sendall(request)
        data = b""
        while chunk := sock.recv(65536):
            data += chunk
        return data


def get(path: bytes, *headers: bytes, method: bytes = b"GET", version: bytes = b"1.1") -> bytes:
    lines = [method + b" " + path + b" HTTP/" + version, b"Host: example", b"Connection: close", *headers]
    return b"\r\n".join(lines) + b"\r\n\r\n"


def errors_logged(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [r.getMessage() for r in caplog.records if r.levelno >= logging.ERROR]


def eventually(what: Callable[[], object]) -> bool:
    deadline = time.monotonic() + WAIT
    while not what():
        if time.monotonic() > deadline:
            return False
        time.sleep(0.01)
    return True


# ------------------------------------------------------------ the scope
@pytest.mark.parametrize("version", VERSIONS)
def test_the_scope_of_a_request(serve: Any, pki: Any, version: str) -> None:
    seen = Seen()
    with start(serve, pki, mounted(recording(seen)), version) as srv, client(pki, version) as c:
        url = srv.url(host="localhost")
        assert c.get(url + "/a%20b/%C3%BC?x=1&y=%20", headers={"X-Mixed": "Caf\u00e9"}).content == b"fine"
    scope = seen.scope
    headers = dict(scope["headers"])
    assert scope["type"] == "http"
    assert scope["asgi"] == {"version": "3.0", "spec_version": "2.3"}
    assert scope["http_version"] == {"h1": "1.1", "h2": "2", "h3": "3"}[version]
    assert (scope["method"], scope["scheme"]) == ("GET", "https" if version == "h3" else "http")
    assert (scope["path"], scope["raw_path"], scope["query_string"]) == ("/a b/\u00fc", b"/a%20b/%C3%BC", b"x=1&y=%20")
    assert scope["root_path"] == ""
    assert headers[b"host"] == url.partition("://")[2].encode()  # also from :authority
    assert b"x-mixed" in headers
    assert [name for name, _ in scope["headers"]].count(b"host") == 1
    assert all(name == name.lower() and not name.startswith(b":") for name in headers)
    assert scope["client"][0] == "127.0.0.1"
    assert scope["client"][1] > 0
    assert scope["server"] == ("127.0.0.1", srv.server.addresses[0].port)
    assert "state" not in scope
    assert seen.messages == [{"type": "http.request", "body": b"", "more_body": False}]


@pytest.mark.parametrize("version", VERSIONS)
def test_headers_changed_by_a_middleware(serve: Any, pki: Any, version: str) -> None:
    """One that removes what a client must not claim protects the application as well."""
    seen = Seen()

    async def verify(request: AsyncRequest, handler: Any) -> Any:
        del request.headers["X-Remote-User"]
        request.headers["X-Verified-User"] = "ada"
        return await handler(request)

    app = Application(middlewares=[verify])
    mount_asgi(app, recording(seen), config=OFF)
    with start(serve, pki, app, version) as srv, client(pki, version) as c:
        assert c.get(srv.url(), headers={"X-Remote-User": "root"}).content == b"fine"
    headers = dict(seen.scope["headers"])
    assert b"x-remote-user" not in headers
    assert headers[b"x-verified-user"] == b"ada"
    assert b"host" in headers


def test_raw_bytes_arrive_as_they_were_sent(serve: Any, pki: Any) -> None:
    seen = Seen()
    with start(serve, pki, mounted(recording(seen))) as srv:
        exchange(srv, get(b"/", b"X-Raw: a\xff\xe9", b"X-Twice: 1", b"X-Twice: 2"))
    assert (b"x-raw", b"a\xff\xe9") in seen.scope["headers"]
    assert [v for n, v in seen.scope["headers"] if n == b"x-twice"] == [b"1", b"2"]


def test_http_1_0(serve: Any, pki: Any) -> None:
    seen = Seen()
    with start(serve, pki, mounted(recording(seen))) as srv:
        assert exchange(srv, b"GET / HTTP/1.0\r\n\r\n").endswith(b"fine")
    assert seen.scope["http_version"] == "1.0"


@pytest.mark.parametrize(
    ("mount", "root_path", "url", "scope"),
    [
        ("/", "", "/", ("/", b"/", "")),
        ("/api", "", "/api", ("/api", b"/api", "/api")),
        ("/api/", "", "/api/x", ("/api/x", b"/api/x", "/api")),
        ("/", "/shop/", "/x%20y", ("/shop/x y", b"/shop/x%20y", "/shop")),
        ("/api", "/shop", "/api/x", ("/shop/api/x", b"/shop/api/x", "/shop/api")),
    ],
)
def test_paths(serve: Any, pki: Any, mount: str, root_path: str, url: str, scope: tuple[str, bytes, str]) -> None:
    seen = Seen()
    app = mounted(recording(seen), mount, asgi=ASGIConfig(root_path=root_path, lifespan=Lifespan.OFF))
    with start(serve, pki, app) as srv, client(pki) as c:
        assert c.get(srv.url() + url).content == b"fine"
    assert (seen.scope["path"], seen.scope["raw_path"], seen.scope["root_path"]) == scope


def test_other_routes_are_left_alone(serve: Any, pki: Any) -> None:
    app = Application()
    app.get("/api/own")(lambda request: Response(text="own"))
    mount_asgi(app, recording(Seen()), "/api", config=OFF)
    with start(serve, pki, app) as srv, client(pki) as c:
        assert c.get(srv.url() + "/api/own").content == b"own"
        assert c.get(srv.url() + "/api/other").content == b"fine"
        assert c.get(srv.url() + "/apiother").status_code == 404
        assert c.get(srv.url() + "/").status_code == 404


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("slash", ["%2F", "%2f"])
def test_an_encoded_slash_does_not_lead_past_another_route(serve: Any, pki: Any, version: str, slash: str) -> None:
    """The application decodes the path: it would serve what belongs to a route before it."""
    seen = Seen()
    app = Application()
    app.route("*", "/own/{path:.*}")(lambda request: Response(status=403))
    app.get("/one/page")(lambda request: Response(status=403))
    mount_asgi(app, recording(Seen()), "/lan", config=OFF, networks=["192.0.2.0/24"])
    mount_asgi(app, recording(seen), config=OFF)
    with start(serve, pki, app, version) as srv, client(pki, version) as c:
        for path in ("/own/x", "/one/page", "/lan/x"):
            assert c.get(srv.url() + path).status_code == 403
        for path in (f"/own{slash}x", f"/own{slash}x{slash}y", f"/%6Fwn{slash}x", f"/one{slash}page", f"/lan{slash}x"):
            assert c.get(srv.url() + path).status_code == 404, path
        assert seen.scope == {}
        # No other route has these.
        for path in (f"/a{slash}b", f"/a/own{slash}x", f"/one{slash}other"):
            assert c.get(srv.url() + path).content == b"fine"
            assert seen.scope["path"] == path.replace(slash, "/")
            assert seen.scope["raw_path"] == path.encode()


@pytest.mark.parametrize(("path", "then"), [("/own/x", 403), ("/own%2Fx", 404)])
@pytest.mark.parametrize("keep", [True, False])
def test_routes_that_change_meanwhile_count_for_the_next_request(
    serve: Any, pki: Any, path: str, then: int, keep: bool
) -> None:
    """A request keeps the routes it was matched with, with an encoded slash as well."""

    class Update(AsyncMiddleware):
        async def __call__(self, request: AsyncRequest, handler: Any) -> StreamResponse:
            if (route := request.match_info.route) is not None and len(app.router) == 1:
                with app.update_routes() as update:
                    update.remove(route)
                    update.add_route("*", "/own/{path:.*}", lambda request: Response(status=403))
                    if keep:  # behind the new one
                        update.add_route("*", "/{path:.*}", route.handler)
            return await handler(request)

    app = Application(runtime_routes=True, middlewares=[Update()])
    mount_asgi(app, recording(Seen()), config=OFF)
    with start(serve, pki, app) as srv, client(pki) as c:
        assert [c.get(srv.url() + path).status_code for _ in range(2)] == [200, then]


@pytest.mark.parametrize("method", ["POST", "DELETE", "OPTIONS", "PROPFIND"])
def test_every_method(serve: Any, pki: Any, method: str) -> None:
    seen = Seen()
    with start(serve, pki, mounted(recording(seen))) as srv, client(pki) as c:
        assert c.request(method, srv.url() + "/").content == b"fine"
    assert seen.scope["method"] == method


PROXY = b"X-Forwarded-For: 203.0.113.7"


@pytest.mark.parametrize(
    ("config", "headers", "client_host", "scheme"),
    [
        ({}, [PROXY, b"X-Forwarded-Proto: https"], "127.0.0.1", "http"),
        ({"trusted_proxies": ["127.0.0.1"]}, [PROXY, b"X-Forwarded-Proto: https"], "203.0.113.7", "http"),
        (
            {"trusted_proxies": ["127.0.0.1"], "forwarded_origin": True},
            [PROXY, b"X-Forwarded-Proto: https"],
            "203.0.113.7",
            "https",
        ),
        ({"trusted_proxies": ["192.0.2.1"], "forwarded_origin": True}, [PROXY], "127.0.0.1", "http"),
        ({"public_origin": "https://app.example"}, [], "127.0.0.1", "https"),
    ],
)
def test_behind_a_proxy(
    serve: Any, pki: Any, config: dict[str, Any], headers: list[bytes], client_host: str, scheme: str
) -> None:
    """Only as far as the server's own configuration believes it."""
    seen = Seen()
    with start(serve, pki, mounted(recording(seen)), **config) as srv:
        exchange(srv, get(b"/", *headers))
    assert seen.scope["client"][0] == client_host
    assert (seen.scope["client"][1] == 0) is (client_host != "127.0.0.1")
    assert seen.scope["scheme"] == scheme


def test_an_ipv4_client_of_a_listener_for_both_families() -> None:
    seen = Seen()
    server = SyncServer(mounted(recording(seen)), ServerConfig(listen=[ListenConfig(host="::", port=0)]))
    try:
        server.start()
    except OSError:
        pytest.skip("no IPv6 here")
    try:
        with socket.create_connection(("127.0.0.1", server.addresses[0].port), timeout=WAIT) as sock:
            sock.sendall(get(b"/"))
            assert sock.recv(65536)
    except ConnectionRefusedError:
        pytest.skip("the listener takes IPv6 only")
    finally:
        server.stop()
    assert seen.scope["client"][0] == "127.0.0.1"


def test_a_unix_socket_has_no_client() -> None:
    seen = Seen()
    app = mounted(recording(seen))
    server = SyncServer(app, ServerConfig(listen=[ListenConfig(host="127.0.0.1", port=0)]))
    server.start()
    try:
        # Not in tmp_path: the path of a socket has to be short.
        with tempfile.TemporaryDirectory() as folder, socket.socket(socket.AF_UNIX) as sock:
            path = f"{folder}/s"
            server.start_unix_listener(UnixListenConfig(path=path))
            sock.settimeout(WAIT)
            sock.connect(path)
            sock.sendall(get(b"/"))
            assert sock.recv(65536)
    finally:
        server.stop()
    assert seen.scope["client"] is None
    assert seen.scope["server"] == (path, None)


@pytest.mark.parametrize(
    ("config", "headers", "scheme"),
    [
        ({"trusted_proxies": ["127.0.0.1"], "forwarded_origin": True}, [], "http"),
        ({"trusted_proxies": ["127.0.0.1"], "forwarded_origin": True}, [b"X-Forwarded-Proto: https"], "https"),
        ({"public_origin": "https://shop.example"}, [], "https"),
    ],
)
@pytest.mark.parametrize("host", [b"GET / HTTP/1.0\r\n", b"GET / HTTP/1.1\r\nConnection: close\r\nHost:\r\n"])
def test_a_request_without_a_host(
    serve: Any, pki: Any, config: dict[str, Any], headers: list[bytes], scheme: str, host: bytes
) -> None:
    """Such as the health check of a load balancer."""
    seen = Seen()
    with start(serve, pki, mounted(recording(seen)), **config) as srv:
        data = exchange(srv, host + b"".join(h + b"\r\n" for h in headers) + b"\r\n")
    assert data.startswith(b"HTTP/1.1 200") or data.startswith(b"HTTP/1.0 200")
    assert seen.scope["scheme"] == scheme


# ------------------------------------------------------------ the request's body
@pytest.mark.parametrize("version", VERSIONS)
def test_a_body_arrives_in_order(serve: Any, pki: Any, version: str) -> None:
    seen = Seen()
    parts = [bytes([65 + i]) * 50_000 for i in range(8)]
    with start(serve, pki, mounted(recording(seen)), version) as srv, client(pki, version) as c:
        assert c.post(srv.url(host="localhost"), content=iter(parts)).content == b"fine"
    assert b"".join(m["body"] for m in seen.messages) == b"".join(parts)
    assert [m["more_body"] for m in seen.messages] == [True] * (len(seen.messages) - 1) + [False]


#: Of a small body the server waits for the rest before it calls anyone.
LONG = b"Content-Length: 1000000"


def raising_on_disconnect(seen: Seen) -> Any:
    """As frameworks do: they can't go on without the body."""

    async def then(scope: Scope, receive: Receive, send: Send) -> None:
        while True:
            message = await receive()
            seen.messages.append(message)
            if message["type"] == "http.disconnect":
                raise LookupError("the client is gone")
            if not message["more_body"]:
                return

    return recording(seen, then)


def answering_on_disconnect(seen: Seen) -> Any:
    async def then(scope: Scope, receive: Receive, send: Send) -> None:
        while (message := await receive())["type"] != "http.disconnect":
            pass
        seen.messages.append(message)
        await answer(send, b"ignored")

    return recording(seen, then)


@pytest.mark.parametrize("make", [raising_on_disconnect, answering_on_disconnect])
def test_a_body_that_is_too_large_is_a_413(
    serve: Any, pki: Any, caplog: pytest.LogCaptureFixture, make: Callable[[Seen], Any]
) -> None:
    seen = Seen()
    with start(serve, pki, mounted(make(seen), max_body_size=1000)) as srv, client(pki) as c:
        assert c.post(srv.url(), content=iter([b"x" * 600] * 4)).status_code == 413
    assert seen.messages[-1] == {"type": "http.disconnect"}
    assert errors_logged(caplog) == []


def test_the_limit_of_the_mount_replaces_that_of_the_server(serve: Any, pki: Any) -> None:
    app = mounted(recording(Seen()), max_body_size=5000)
    with start(serve, pki, app, limits=ServerLimits(max_body_size=1000)) as srv, client(pki) as c:
        assert c.post(srv.url(), content=b"x" * 5000).content == b"fine"


@pytest.mark.parametrize("make", [raising_on_disconnect, answering_on_disconnect])
def test_a_body_that_stops_coming_is_a_408(
    serve: Any, pki: Any, caplog: pytest.LogCaptureFixture, make: Callable[[Seen], Any]
) -> None:
    with start(serve, pki, mounted(make(Seen()), body_read_timeout=0.2)) as srv:
        data = exchange(srv, get(b"/", LONG, method=b"POST") + b"abc")
    assert data.startswith(b"HTTP/1.1 408 ")
    assert errors_logged(caplog) == []


def test_a_client_that_leaves_while_it_sends(serve: Any, pki: Any, caplog: pytest.LogCaptureFixture) -> None:
    """Anyone can do that: no error of the application's, whatever it raises then."""
    seen = Seen()
    with start(serve, pki, mounted(raising_on_disconnect(seen))) as srv:
        with connect(srv) as sock:
            sock.sendall(get(b"/", LONG, method=b"POST") + b"abc")
            assert eventually(lambda: seen.messages)
        assert seen.over.wait(WAIT)
    assert seen.messages[-1] == {"type": "http.disconnect"}
    assert errors_logged(caplog) == []


# ------------------------------------------------------------ the response
@pytest.mark.parametrize("version", VERSIONS)
def test_status_headers_and_body(serve: Any, pki: Any, version: str) -> None:
    headers = [(b"x-one", b"1"), (b"set-cookie", b"a=1"), (b"set-cookie", b"b=2")]
    app = recording(Seen(), lambda s, r, send: answer(send, b"made", 201, headers))
    with start(serve, pki, mounted(app), version) as srv, client(pki, version) as c:
        r = c.get(srv.url(host="localhost"))
    assert (r.status_code, r.content, r.headers["x-one"]) == (201, b"made", "1")
    assert r.headers.get_all("set-cookie") == ["a=1", "b=2"]


def test_header_bytes_are_sent_as_they_are(serve: Any, pki: Any) -> None:
    app = recording(Seen(), lambda s, r, send: answer(send, headers=[[b"x-raw", b"a\xff\xe9"]]))
    with start(serve, pki, mounted(app)) as srv:
        assert b"x-raw: a\xff\xe9\r\n" in exchange(srv, get(b"/"))


@pytest.mark.parametrize("version", VERSIONS)
def test_a_streamed_response(serve: Any, pki: Any, version: str) -> None:
    """Each part goes out at once: the client has the first before the application makes the second."""
    go_on = threading.Event()

    async def then(scope: Scope, receive: Receive, send: Send) -> None:
        await send({"type": "http.response.start", "status": 200})
        await send({"type": "http.response.body", "body": b"first", "more_body": True})
        await asyncio.to_thread(go_on.wait, WAIT)
        await send({"type": "http.response.body", "body": b"second", "more_body": True})
        await send({"type": "http.response.body"})

    with start(serve, pki, mounted(recording(Seen(), then)), version) as srv, client(pki, version) as c:
        with c.stream("GET", srv.url(host="localhost")) as r:
            parts = r.iter_bytes()
            assert next(parts) == b"first"
            assert not go_on.is_set()
            go_on.set()
            assert b"".join(parts) == b"second"


@pytest.mark.parametrize("version", VERSIONS)
def test_head_has_the_length_and_no_body(serve: Any, pki: Any, version: str) -> None:
    for body in (b"fine", b""):
        app = recording(Seen(), lambda s, r, send, body=body: answer(send, body, headers=[(b"content-length", b"4")]))
        with start(serve, pki, mounted(app), version) as srv, client(pki, version) as c:
            for _ in range(2):
                r = c.request("HEAD", srv.url(host="localhost"))
                assert (r.status_code, r.content, r.headers["content-length"]) == (200, b"", "4")


@pytest.mark.parametrize("status", [204, 304])
def test_a_response_without_a_body(serve: Any, pki: Any, status: int) -> None:
    app = recording(Seen(), lambda s, r, send: answer(send, b"", status, []))
    with start(serve, pki, mounted(app)) as srv:
        head, _, body = exchange(srv, get(b"/")).partition(b"\r\n\r\n")
    assert head.startswith(b"HTTP/1.1 %d " % status)
    assert body == b""


def test_chunked_is_the_servers_business(serve: Any, pki: Any) -> None:
    """Some applications name the transfer coding themselves."""

    async def then(scope: Scope, receive: Receive, send: Send) -> None:
        await send({"type": "http.response.start", "status": 200, "headers": [(b"transfer-encoding", b"chunked")]})
        await send({"type": "http.response.body", "body": b"ab", "more_body": True})
        await send({"type": "http.response.body", "body": b"c"})

    with start(serve, pki, mounted(recording(Seen(), then))) as srv:
        with client(pki) as c:
            assert c.get(srv.url()).content == b"abc"
        assert exchange(srv, get(b"/")).lower().count(b"transfer-encoding") == 1


@pytest.mark.parametrize("name", [b":status", b":reason", b"a b", b"a\r\nb"])
def test_a_header_that_is_none_is_refused(serve: Any, pki: Any, caplog: pytest.LogCaptureFixture, name: bytes) -> None:
    app = recording(Seen(), lambda s, r, send: answer(send, headers=[(name, b"200 Fooled")]))
    with start(serve, pki, mounted(app)) as srv:
        data = exchange(srv, get(b"/"))
    assert data.startswith(b"HTTP/1.1 500 Internal Server Error\r\n")
    assert b"Fooled" not in data
    assert len(errors_logged(caplog)) == 1


def test_after_a_response_that_cannot_be_sent_another_one_can(serve: Any, pki: Any) -> None:
    async def then(scope: Scope, receive: Receive, send: Send) -> None:
        with pytest.raises(ValueError, match=r"line break|header"):
            await answer(send, headers=[(b"x", b"a\r\nb")])
        await answer(send, b"sorry", 500)

    with start(serve, pki, mounted(recording(Seen(), then))) as srv, client(pki) as c:
        r = c.get(srv.url())
    assert (r.status_code, r.content) == (500, b"sorry")


# ------------------------------------------------------------ a body sent whole with "more to come"
def whole_then(*rest: Message, before_end: Callable[[Receive], Any] | None = None) -> Any:
    async def then(scope: Scope, receive: Receive, send: Send) -> None:
        await receive()
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-length", b"4")]})
        await send({"type": "http.response.body", "body": b"fine", "more_body": True})
        if before_end is not None:
            await before_end(receive)
        for message in rest:
            await send({"type": "http.response.body", **message})

    return then


def test_a_whole_body_needs_no_end_to_arrive(serve: Any, pki: Any) -> None:
    go_on, told = threading.Event(), []

    async def before_end(receive: Receive) -> None:
        listener = asyncio.ensure_future(receive())
        await asyncio.to_thread(go_on.wait, WAIT)
        told.append(listener.done())  # not before the application ended its response
        before_end.listener = listener  # type: ignore[attr-defined]

    seen = Seen()

    async def then(scope: Scope, receive: Receive, send: Send) -> None:
        await whole_then({}, before_end=before_end)(scope, receive, send)
        told.append(await before_end.listener)  # type: ignore[attr-defined]

    with start(serve, pki, mounted(recording(seen, then))) as srv, client(pki) as c:
        assert c.get(srv.url()).content == b"fine"
        assert not seen.over.is_set()
        go_on.set()
        assert seen.over.wait(WAIT)
    assert told == [False, {"type": "http.disconnect"}]
    assert seen.errors == []


@pytest.mark.parametrize(
    ("rest", "error"), [(({"body": b"more"},), "more than its Content-Length"), ((), "without completing")]
)
def test_a_whole_body_that_goes_on_is_an_error(
    serve: Any, pki: Any, caplog: pytest.LogCaptureFixture, rest: tuple[Message, ...], error: str
) -> None:
    with start(serve, pki, mounted(recording(Seen(), whole_then(*rest)))) as srv, client(pki) as c:
        assert c.get(srv.url()).content == b"fine"
    assert eventually(lambda: errors_logged(caplog))
    assert error in str(caplog.records[-1].exc_info) or any(error in str(r.exc_info) for r in caplog.records)


# ------------------------------------------------------------ work after the response
def test_background_work_after_the_response(serve: Any, pki: Any) -> None:
    go_on = threading.Event()
    told: list[Message] = []

    async def then(scope: Scope, receive: Receive, send: Send) -> None:
        await receive()
        await answer(send)
        told.append(await receive())
        await asyncio.to_thread(go_on.wait, WAIT)

    seen = Seen()
    with start(serve, pki, mounted(recording(seen, then))) as srv, client(pki) as c:
        assert c.get(srv.url()).content == b"fine"
        assert not seen.over.is_set()
        go_on.set()
        assert seen.over.wait(WAIT)
    assert told == [{"type": "http.disconnect"}]


# ------------------------------------------------------------ applications that do it wrong
def no_response(scope: Scope, receive: Receive, send: Send) -> Any:
    return asyncio.sleep(0)


async def only_a_start(scope: Scope, receive: Receive, send: Send) -> None:
    await send({"type": "http.response.start", "status": 200})


async def body_first(scope: Scope, receive: Receive, send: Send) -> None:
    await send({"type": "http.response.body", "body": b"x"})


async def two_starts(scope: Scope, receive: Receive, send: Send) -> None:
    await only_a_start(scope, receive, send)
    await only_a_start(scope, receive, send)


async def unknown_message(scope: Scope, receive: Receive, send: Send) -> None:
    await send({"type": "websocket.send", "text": "x"})


async def raising(scope: Scope, receive: Receive, send: Send) -> None:
    raise LookupError("a bug")


@pytest.mark.parametrize(
    "app", [no_response, only_a_start, body_first, two_starts, unknown_message, raising], ids=lambda f: f.__name__
)
def test_an_error_before_the_response_is_a_500(
    serve: Any, pki: Any, caplog: pytest.LogCaptureFixture, app: Any
) -> None:
    with start(serve, pki, mounted(app)) as srv, client(pki) as c:
        assert c.get(srv.url()).status_code == 500
    assert len(errors_logged(caplog)) == 1


@pytest.mark.parametrize("fail", [True, False])
def test_an_unfinished_response_drops_the_connection(
    serve: Any, pki: Any, caplog: pytest.LogCaptureFixture, fail: bool
) -> None:
    async def then(scope: Scope, receive: Receive, send: Send) -> None:
        await only_a_start(scope, receive, send)
        await send({"type": "http.response.body", "body": b"part", "more_body": True})
        if fail:
            raise LookupError("a bug")

    with start(serve, pki, mounted(recording(Seen(), then))) as srv:
        with client(pki) as c, pytest.raises(WirehawkError):
            c.get(srv.url())
    assert len(errors_logged(caplog)) == 1


def test_messages_after_the_response_are_errors(serve: Any, pki: Any) -> None:
    async def then(scope: Scope, receive: Receive, send: Send) -> None:
        await answer(send)
        with pytest.raises(RuntimeError, match="twice"):
            await send({"type": "http.response.start", "status": 200})
        with pytest.raises(RuntimeError, match="after its response"):
            await send({"type": "http.response.body", "body": b"x"})

    seen = Seen()
    with start(serve, pki, mounted(recording(seen, then))) as srv, client(pki) as c:
        assert c.get(srv.url()).content == b"fine"
        assert seen.over.wait(WAIT)
    assert seen.errors == []


# ------------------------------------------------------------ a client that leaves
@pytest.mark.parametrize("respond", [True, False])
@pytest.mark.parametrize("disconnect", list(ClientDisconnect))
def test_a_client_that_leaves_before_the_response(
    serve: Any, pki: Any, caplog: pytest.LogCaptureFixture, respond: bool, disconnect: ClientDisconnect
) -> None:
    told: list[Message] = []

    async def then(scope: Scope, receive: Receive, send: Send) -> None:
        await receive()
        seen.messages.append({})
        told.append(await receive())
        if respond:
            await answer(send)

    seen = Seen()
    with start(serve, pki, mounted(recording(seen, then)), client_disconnect=disconnect) as srv:
        with connect(srv) as sock:
            sock.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            assert eventually(lambda: seen.messages)
        assert seen.over.wait(WAIT)
    if disconnect is ClientDisconnect.CONTINUE:
        assert told == [{"type": "http.disconnect"}]
    assert errors_logged(caplog) == []


def test_a_client_that_leaves_a_stream(serve: Any, pki: Any, caplog: pytest.LogCaptureFixture) -> None:
    """Sending does nothing from then on, and lets other requests have their turn."""
    turns: list[int] = []

    async def then(scope: Scope, receive: Receive, send: Send) -> None:
        await send({"type": "http.response.start", "status": 200})
        ticks = 0

        async def tick() -> None:
            nonlocal ticks
            while True:
                ticks += 1
                await asyncio.sleep(0)

        ticker = asyncio.ensure_future(tick())
        while (await_told := asyncio.ensure_future(receive())) and not seen.messages:
            await send({"type": "http.response.body", "body": b"x" * 65_536, "more_body": True})
            if await_told.done():
                seen.messages.append(await_told.result())
                if seen.messages[-1]["type"] != "http.disconnect":
                    seen.messages.clear()
        before = ticks
        for _ in range(100):
            await send({"type": "http.response.body", "body": b"x", "more_body": True})
        turns.append(ticks - before)
        ticker.cancel()

    seen = Seen()
    with start(serve, pki, mounted(recording(seen, then))) as srv:
        with connect(srv) as sock:
            sock.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            assert sock.recv(1000)
        assert seen.over.wait(WAIT)
    assert seen.errors == []
    assert turns[0] >= 90
    assert errors_logged(caplog) == []


def test_a_client_that_left_shows_as_aborted(serve: Any, pki: Any, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO, logger="wirehawk.access")
    with start(serve, pki, mounted(answering_on_disconnect(seen := Seen()))) as srv:
        with connect(srv) as sock:
            sock.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            time.sleep(0.1)
        assert seen.over.wait(WAIT)
        assert eventually(lambda: any("aborted" in r.getMessage() for r in caplog.records))


def test_a_waiting_receive_ends_when_the_response_fails(serve: Any, pki: Any) -> None:
    """The first part was the whole body, so the response is out, and the application goes on with a wrong one."""
    seen = Seen()

    async def then(scope: Scope, receive: Receive, send: Send) -> None:
        await receive()
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-length", b"2")]})
        await send({"type": "http.response.body", "body": b"hi", "more_body": True})
        waiting = asyncio.ensure_future(receive())
        await asyncio.sleep(0.05)
        assert not waiting.done()
        await send({"type": "http.response.body", "body": b"", "more_body": False})
        seen.messages.append(await asyncio.wait_for(waiting, WAIT))

    with start(serve, pki, mounted(recording(seen, then))) as srv, client(pki) as c:
        assert c.get(srv.url()).content == b"hi"
        assert seen.over.wait(WAIT)
    assert seen.messages == [{"type": "http.disconnect"}]
    assert seen.errors == []


# ------------------------------------------------------------ lifespan
class Service:
    """An application with a lifespan; ``log`` has what happened."""

    def __init__(self, *, start: Any = "complete", stop: Any = "complete") -> None:
        self.log: list[str] = []
        self._start, self._stop = start, stop
        self.tasks: set[Any] = set()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            self.log.append(f"request {scope['state']['db']}")
            scope["state"]["db"] = "changed"
            await answer(send)
            return
        assert scope["type"] == "lifespan"
        self.tasks.add(asyncio.current_task())
        assert await receive() == {"type": "lifespan.startup"}
        scope["state"]["db"] = "open"
        self.log.append("startup")
        await self._tell(send, "startup", self._start)
        assert await receive() == {"type": "lifespan.shutdown"}
        self.tasks.add(asyncio.current_task())
        self.log.append("shutdown")
        await self._tell(send, "shutdown", self._stop)

    @staticmethod
    async def _tell(send: Send, phase: str, outcome: Any) -> None:
        if isinstance(outcome, Exception):
            raise outcome
        await send({"type": f"lifespan.{phase}.{outcome}", "message": "no database"})


def service(app: Any, mode: Lifespan = Lifespan.AUTO) -> Application:
    return mounted(app, asgi=ASGIConfig(lifespan=mode))


@pytest.mark.parametrize("mode", [Lifespan.AUTO, Lifespan.ON])
def test_startup_state_and_shutdown(serve: Any, pki: Any, mode: Lifespan) -> None:
    asgi = Service()
    with start(serve, pki, service(asgi, mode)) as srv, client(pki) as c:
        assert asgi.log == ["startup"]
        assert c.get(srv.url()).content == b"fine"
        assert c.get(srv.url()).content == b"fine"
    assert asgi.log == ["startup", "request open", "request open", "shutdown"]  # each has its own copy
    assert len(asgi.tasks) == 1


@pytest.mark.parametrize("mode", [Lifespan.AUTO, Lifespan.ON])
def test_a_failed_startup_keeps_the_server_from_starting(serve: Any, pki: Any, mode: Lifespan) -> None:
    asgi = Service(start="failed")
    with pytest.raises(RuntimeError, match="failed to start: no database"), start(serve, pki, service(asgi, mode)):
        pass
    assert asgi.log == ["startup"]


@pytest.mark.parametrize("app", [raising, no_response])
def test_an_application_without_lifespan(serve: Any, pki: Any, app: Any) -> None:
    async def plain(scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan":
            await app(scope, receive, send)
            return
        assert "state" not in scope
        await answer(send)

    with start(serve, pki, service(plain)) as srv, client(pki) as c:
        assert c.get(srv.url()).content == b"fine"
    with (
        pytest.raises(RuntimeError, match="doesn't support the lifespan"),
        start(serve, pki, service(plain, Lifespan.ON)),
    ):
        pass


@pytest.mark.parametrize("error", [None, ValueError("no database")])
def test_a_lifespan_that_raised_is_told(
    serve: Any, pki: Any, caplog: pytest.LogCaptureFixture, error: Exception | None
) -> None:
    """It can be one the application doesn't know, or a startup that failed."""
    caplog.set_level(logging.INFO, logger="wirehawk.asgi")

    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan":
            if error is not None:
                raise error
            return
        await answer(send)

    with start(serve, pki, service(app)) as srv, client(pki) as c:
        assert c.get(srv.url()).content == b"fine"
    lines = [r.getMessage() for r in caplog.records if r.name == "wirehawk.asgi"]
    assert lines == ([] if error is None else [lines[0]])
    assert error is None or "ValueError: no database" in lines[0]


def test_one_application_on_two_mounts_has_one_lifespan(serve: Any, pki: Any) -> None:
    asgi = Service()
    app = Application()
    mount_asgi(app, asgi, "/a")
    mount_asgi(app, asgi, "/b")
    with pytest.raises(ValueError, match="lifespan"):
        mount_asgi(app, asgi, "/c", config=ASGIConfig(lifespan=Lifespan.ON))
    with pytest.raises(ValueError, match="lifespan=AUTO already"):  # its requests would miss the state
        mount_asgi(app, asgi, "/c", config=ASGIConfig(lifespan=Lifespan.OFF))
    with start(serve, pki, app) as srv, client(pki) as c:
        assert asgi.log == ["startup"]
        assert c.get(srv.url() + "/a").content == b"fine"
        assert c.get(srv.url() + "/b").content == b"fine"
        assert c.get(srv.url() + "/c").status_code == 404
    assert asgi.log == ["startup", "request open", "request open", "shutdown"]


def test_a_mount_without_lifespan_comes_first(serve: Any, pki: Any) -> None:
    asgi = Service()
    app = Application()
    off = ASGIConfig(lifespan=Lifespan.OFF)
    mount_asgi(app, asgi, "/a", config=off)
    mount_asgi(app, asgi, "/b", config=off)
    with pytest.raises(ValueError, match="lifespan=OFF already"):
        mount_asgi(app, asgi, "/c")
    with start(serve, pki, app):
        pass
    assert asgi.log == []


def test_a_bound_method_on_two_mounts_has_one_lifespan(serve: Any, pki: Any) -> None:
    """Each look at the method makes another object."""
    asgi = Service()
    app = Application()
    mount_asgi(app, asgi.__call__, "/a")
    mount_asgi(app, asgi.__call__, "/b")
    with start(serve, pki, app):
        pass
    assert asgi.log == ["startup", "shutdown"]


@pytest.mark.parametrize("equal", ["equal", "strict"])
def test_applications_that_compare_equal_have_a_lifespan_each(serve: Any, pki: Any, equal: str) -> None:
    """Two objects are two applications, however they compare."""

    class Equal(Service):
        def __eq__(self, other: object) -> bool:
            if equal == "strict":
                raise TypeError("compared")
            return True

        __hash__ = None  # type: ignore[assignment]

    first, second = Equal(), Equal()
    app = Application()
    mount_asgi(app, first, "/a")
    mount_asgi(app, second, "/b")
    mount_asgi(app, first.__call__, "/c")  # the method of one is no method of the other
    mount_asgi(app, second.__call__, "/d")
    with start(serve, pki, app):
        pass
    assert first.log == second.log
    assert sorted(first.log) == ["shutdown", "shutdown", "startup", "startup"]


@pytest.mark.parametrize("stop", ["failed", LookupError("a bug")])
def test_a_failed_shutdown_is_told(serve: Any, pki: Any, caplog: pytest.LogCaptureFixture, stop: Any) -> None:
    server = start(serve, pki, service(Service(stop=stop)))
    server.__enter__()
    if stop == "failed":
        with pytest.raises(RuntimeError, match="failed to shut down: no database"):
            server.__exit__(None, None, None)
    else:
        server.__exit__(None, None, None)
        assert errors_logged(caplog) == ["The ASGI application's lifespan failed"]


def test_an_application_that_does_not_return_is_cancelled(
    serve: Any, pki: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("wirehawk.asgi._lifespan._RETURN_TIMEOUT", 0.05)
    ended: list[str] = []

    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        await receive()
        await send({"type": "lifespan.startup.complete"})
        await receive()
        await send({"type": "lifespan.shutdown.complete"})
        try:
            await asyncio.sleep(60)
        finally:
            ended.append("cancelled")

    with start(serve, pki, service(app)):
        pass
    assert ended == ["cancelled"]


@pytest.mark.parametrize(
    "kind", ["lifespan.startup.complete", "lifespan.startup.odd", "http.response.start", "lifespan.shutdown.odd"]
)
def test_wrong_messages_during_the_lifespan(serve: Any, pki: Any, kind: str) -> None:
    errors: list[str] = []

    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        await receive()
        if kind == "lifespan.startup.complete":
            await send({"type": kind})
        try:
            await send({"type": kind})
        except RuntimeError as exc:
            errors.append(str(exc))
        if kind != "lifespan.startup.complete":
            await send({"type": "lifespan.startup.complete"})
        await receive()
        await send({"type": "lifespan.shutdown.complete"})

    with start(serve, pki, service(app)):
        pass
    assert len(errors) == 1
    assert kind in errors[0]


def local() -> ServerConfig:
    return ServerConfig(listen=[ListenConfig(host="127.0.0.1", port=0)])


async def test_the_servers_of_one_event_loop_share_a_lifespan() -> None:
    asgi = Service()
    app = service(asgi)
    servers = [AsyncServer(app, local()), AsyncServer(app, local())]
    await asyncio.gather(*(s.start() for s in servers))
    assert asgi.log == ["startup"]
    await servers[0].stop()
    assert asgi.log == ["startup"]
    await servers[1].stop()
    assert asgi.log == ["startup", "shutdown"]
    await servers[1].start()  # and a server that starts again starts it again
    await servers[1].stop()
    assert asgi.log == ["startup", "shutdown"] * 2


async def test_a_cancelled_start_ends_the_lifespan() -> None:
    ended: list[str] = []

    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        try:
            await asyncio.sleep(60)
        finally:
            ended.append("cancelled")

    server = AsyncServer(service(app), local())
    with pytest.raises(TimeoutError):
        await asyncio.wait_for(server.start(), 0.1)
    assert ended == ["cancelled"]


def test_the_server_cleans_up_after_a_hook_that_failed_first(serve: Any, pki: Any) -> None:
    app = Application()

    def fail(_app: Application) -> None:
        raise LookupError("before the mount's own hook")

    app.on_startup.append(fail)
    asgi = Service()
    mount_asgi(app, asgi)
    with pytest.raises(LookupError), start(serve, pki, app):
        pass
    assert asgi.log == []


# ------------------------------------------------------------ mounting
def test_arguments_are_checked() -> None:
    app = Application()

    class Framework:
        async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None: ...

    with pytest.raises(TypeError, match="not the class Framework"):
        mount_asgi(app, Framework)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="not str"):
        mount_asgi(app, "module:app")  # type: ignore[arg-type]
    for path in ("api", "", "/{x}", "/a%20b", "/\u00fc"):
        with pytest.raises(ValueError, match="path must"):
            mount_asgi(app, raising, path)
    for root_path in ("shop", "/a%20b", "/\u00fc"):
        with pytest.raises(ValueError, match="root_path must"):
            ASGIConfig(root_path=root_path)
    with pytest.raises(TypeError, match="root_path must be a str"):
        ASGIConfig(root_path=None)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="maybe"):
        ASGIConfig(lifespan="maybe")  # type: ignore[arg-type]
    assert ASGIConfig(lifespan="on").lifespan is Lifespan.ON  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="unknown route options"):
        mount_asgi(app, raising, speed=3)  # type: ignore[call-arg]


def test_threaded_mode_is_refused_at_the_start() -> None:
    config = ServerConfig(
        listen=[ListenConfig(host="127.0.0.1", port=0)], execution=ExecutionConfig(mode=ExecutionMode.THREADED)
    )
    with pytest.raises(TypeError, match="async"):
        SyncServer(mounted(raising), config).start()


def test_middlewares_and_access_rules_hold(serve: Any, pki: Any) -> None:
    seen: list[str] = []

    async def middleware(request: AsyncRequest, handler: Any) -> Any:
        seen.append(request.path)
        return await handler(request)

    app = Application(middlewares=[middleware])
    mount_asgi(app, recording(Seen()), config=OFF, networks=["192.0.2.0/24"])
    mount_asgi(app, recording(Seen()), "/open", config=OFF)
    with start(serve, pki, app) as srv, client(pki) as c:
        assert c.get(srv.url() + "/x").status_code == 403
    assert seen in ([], ["/x"])


def test_it_uses_the_public_api_only() -> None:
    """The server and the core know nothing of ASGI, and the adapter nothing of their insides."""
    root = Path(__file__).parent.parent

    def imports(file: Path) -> Iterator[str]:
        for node in ast.walk(ast.parse(file.read_text())):
            if isinstance(node, ast.ImportFrom) and not node.level:
                yield from (f"{node.module}.{alias.name}" for alias in node.names)
            elif isinstance(node, ast.Import):
                yield from (alias.name for alias in node.names)

    for package in wirehawk.asgi.__path__:
        for file in Path(package).rglob("*.py"):
            for name in imports(file):
                assert not (name.startswith("wirehawk") and "._" in name), f"{file.name} imports {name}"
    for folder in ("server", "client", "core/python"):
        for file in (root / folder).rglob("*.py"):
            assert not any("asgi" in name.lower() for name in imports(file)), file
