"""``ServerConfig.security_headers``: one preset for the application's responses and the server's own errors."""

from __future__ import annotations

import socket
from dataclasses import FrozenInstanceError, replace
from pathlib import Path
from typing import Any

import pytest
from wirehawk import WebSocketHandshakeError
from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion, SyncClient
from wirehawk.web import (
    Application,
    AsyncRequest,
    AsyncStreamResponse,
    CompressionConfig,
    EventSourceResponse,
    ExecutionMode,
    FileResponse,
    FrameOptions,
    HSTSConfig,
    HTTPConflict,
    ProxyResponse,
    ReferrerPolicy,
    Request,
    Response,
    SecurityHeadersConfig,
    ServerConfig,
    ServerLimits,
    ServerSentEvent,
    StreamResponse,
    SyncRequest,
    SyncStreamResponse,
    WebSocketConfig,
)

CFG = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_1_1)
PRESET = {"x-content-type-options": "nosniff", "referrer-policy": "no-referrer", "x-frame-options": "DENY"}
ON = ServerConfig(security_headers=SecurityHeadersConfig())
MODES = [ExecutionMode.AUTO, ExecutionMode.THREADED]
BIG = 300 * 1024 + 7  # above FileResponse.INLINE_LIMIT: streamed in chunks
TOO_MANY = {f"x-h{i}": "v" for i in range(40)}  # refused with a native 431 on every protocol


def preset_of(headers: Any) -> dict[str, list[str]]:
    return {name: headers.get_all(name) for name in PRESET if headers.get_all(name)}


ONCE = {name: [value] for name, value in PRESET.items()}


def raw_request(port: int, data: bytes) -> list[bytes]:
    """The lines of the response's head."""
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        s.sendall(data)
        out = b""
        while chunk := s.recv(65536):
            out += chunk
    return out.partition(b"\r\n\r\n")[0].split(b"\r\n")


@pytest.fixture
def files(tmp_path: Path) -> Path:
    (tmp_path / "small.html").write_text("<p>hi</p>")
    (tmp_path / "big.bin").write_bytes(b"x" * BIG)
    return tmp_path


def add_sync_routes(app: Application, files: Path) -> None:
    @app.get("/sync/plain")
    def plain(request: SyncRequest) -> Response:
        return Response(text="ok")

    @app.get("/sync/stream")
    def stream(request: SyncRequest) -> StreamResponse:
        resp = SyncStreamResponse(content_type="text/csv")
        resp.prepare(request)
        resp.write(b"chunk")
        resp.write_eof()
        return resp

    @app.get("/sync/iter")
    def iter_(request: SyncRequest) -> StreamResponse:
        return StreamResponse(content=[b"a", b"b"])

    @app.get("/sync/file/{name}")
    def file(request: SyncRequest) -> FileResponse:
        return FileResponse(files / request.match_info["name"])

    @app.get("/sync/raise")
    def raise_(request: SyncRequest) -> Response:
        raise HTTPConflict()

    @app.get("/sync/boom")
    def boom(request: SyncRequest) -> Response:
        raise RuntimeError("handler failed")


def add_async_routes(app: Application, files: Path) -> None:
    @app.get("/async/plain")
    async def plain(request: AsyncRequest) -> Response:
        return Response(text="ok")

    @app.get("/async/stream")
    async def stream(request: AsyncRequest) -> StreamResponse:
        resp = AsyncStreamResponse(content_type="text/csv")
        await resp.prepare(request)
        await resp.write(b"chunk")
        await resp.write_eof()
        return resp

    @app.get("/async/iter")
    async def iter_(request: AsyncRequest) -> StreamResponse:
        return StreamResponse(content=[b"a", b"b"])

    @app.get("/async/events")
    async def events(request: AsyncRequest) -> EventSourceResponse:
        async def source():
            yield ServerSentEvent("x")

        return EventSourceResponse(source())

    @app.get("/async/file/{name}")
    async def file(request: AsyncRequest) -> FileResponse:
        return FileResponse(files / request.match_info["name"])

    @app.get("/async/raise")
    async def raise_(request: AsyncRequest) -> Response:
        raise HTTPConflict()

    @app.get("/async/boom")
    async def boom(request: AsyncRequest) -> Response:
        raise RuntimeError("handler failed")


def requests_for(form: str) -> list[tuple[str, str, dict[str, str], int]]:
    out: list[tuple[str, str, dict[str, str], int]] = [
        ("GET", f"/{form}/plain", {}, 200),
        ("HEAD", f"/{form}/plain", {}, 200),
        ("GET", f"/{form}/stream", {}, 200),
        ("GET", f"/{form}/iter", {}, 200),
        ("GET", f"/{form}/file/small.html", {}, 200),
        ("GET", f"/{form}/file/big.bin", {}, 200),
        ("GET", f"/{form}/file/big.bin", {"Range": "bytes=0-9"}, 206),
        ("GET", f"/{form}/file/big.bin", {"Range": "bytes=9999999-"}, 416),
        ("GET", f"/{form}/raise", {}, 409),
        ("GET", f"/{form}/boom", {}, 500),
        ("GET", "/static/small.html", {}, 200),
        ("GET", "/static/big.bin", {}, 200),
        ("GET", "/static/none", {}, 404),
        ("GET", "/missing", {}, 404),
        ("POST", f"/{form}/plain", {}, 405),
    ]
    if form == "async":
        out.append(("GET", "/async/events", {}, 200))
    return out


@pytest.mark.parametrize("version", [HTTPVersion.HTTP_1_1, HTTPVersion.HTTP_2], ids=["h1", "h2"])
@pytest.mark.parametrize("extras", ["plain", "hook", "middleware"])
@pytest.mark.parametrize(
    ("mode", "form"),
    [(ExecutionMode.AUTO, "async"), (ExecutionMode.AUTO, "sync"), (ExecutionMode.THREADED, "sync")],
    ids=["auto-async", "auto-sync", "threaded"],
)
@pytest.mark.parametrize("enabled", [True, False], ids=["on", "off"])
def test_every_application_response(serve, files, mode, form, extras, version, enabled):
    app = Application(config=ON if enabled else None)
    if form == "async":
        add_async_routes(app, files)
    else:
        add_sync_routes(app, files)
    app.add_static("/static", files)
    if extras == "hook":
        app.on_response_prepare.append(lambda request, response: None)
    elif extras == "middleware":

        async def async_mw(request: AsyncRequest, handler: Any) -> StreamResponse:
            return await handler(request)

        def sync_mw(request: SyncRequest, handler: Any) -> StreamResponse:
            return handler(request)

        app.middlewares.append(async_mw if mode is ExecutionMode.AUTO else sync_mw)
    cfg = ClientConfig(trust_env=False, http_version=version)
    with serve(app, mode=mode) as srv, SyncClient(config=cfg) as c:
        for method, path, headers, status in requests_for(form):
            r = c.request(method, srv.url() + path, headers=headers)
            assert r.status_code == status, path
            assert preset_of(r.headers) == (ONCE if enabled else {}), (method, path)
        etag = c.get(srv.url() + f"/{form}/file/small.html").headers["etag"]
        r = c.get(srv.url() + f"/{form}/file/small.html", headers={"If-None-Match": etag})
        assert r.status_code == 304 and preset_of(r.headers) == (ONCE if enabled else {})


def test_paths_refused_by_strict_paths(serve):
    app = Application(config=ON)
    for mode in MODES:
        with serve(app, mode=mode, strict_paths=True) as srv:
            head = raw_request(
                srv.server.addresses[0].port, b"GET /a//b HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
            )
        assert head[0].startswith(b"HTTP/1.1 404 ") and b"X-Frame-Options: DENY" in head


def test_with_compression(serve):
    app = Application(config=ON)

    @app.get("/")
    def index(request: SyncRequest) -> Response:
        return Response(text="x" * 4096)

    with serve(app, compression=CompressionConfig(enabled=True)) as srv, SyncClient(config=CFG) as c:
        r = c.get(srv.url())
    assert r.headers["content-encoding"] and preset_of(r.headers) == ONCE


# ------------------------------------------------------------------ precedence
@pytest.mark.parametrize("mode", MODES)
def test_explicit_headers_win_without_duplicates(serve, mode):
    app = Application(config=ON)

    @app.get("/handler")
    def handler(request: SyncRequest) -> Response:
        return Response(text="x", headers={"x-frame-options": "SAMEORIGIN", "REFERRER-POLICY": "same-origin"})

    @app.get("/hook")
    def hooked(request: SyncRequest) -> Response:
        return Response(text="x")

    @app.get("/error")
    def error(request: SyncRequest) -> Response:
        raise HTTPConflict(headers={"X-Frame-Options": "SAMEORIGIN"})

    def hook(request: Request, response: StreamResponse) -> None:
        # Preset values are filled in later: a default of the application's own still applies.
        assert "X-Content-Type-Options" not in response.headers
        if request.path == "/hook":
            response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")

    app.on_response_prepare.append(hook)
    with serve(app, mode=mode) as srv, SyncClient(config=CFG) as c:
        r = c.get(srv.url() + "/handler")
        assert preset_of(r.headers) == ONCE | {"x-frame-options": ["SAMEORIGIN"], "referrer-policy": ["same-origin"]}
        for path in ("/hook", "/error"):
            assert preset_of(c.get(srv.url() + path).headers) == ONCE | {"x-frame-options": ["SAMEORIGIN"]}


def test_a_shared_response_is_not_changed(serve):
    app = Application(config=ON)
    shared = Response(text="x")

    @app.get("/")
    def index(request: SyncRequest) -> Response:
        return shared

    with serve(app) as srv, SyncClient(config=CFG) as c:
        for _ in range(2):
            assert preset_of(c.get(srv.url()).headers) == ONCE
    assert preset_of(shared.headers) == {}


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("frame_options", [FrameOptions.SAMEORIGIN, None])
def test_frame_options(serve, mode, frame_options):
    preset = SecurityHeadersConfig(frame_options=frame_options)
    app = Application(config=ServerConfig(security_headers=preset))
    expected = {k: v for k, v in ONCE.items() if k != "x-frame-options"}
    if frame_options:
        expected["x-frame-options"] = [frame_options]
    with serve(app, mode=mode, limits=ServerLimits(max_headers=20)) as srv, SyncClient(config=CFG) as c:
        for headers, status in (({}, 404), (TOO_MANY, 431)):
            r = c.get(srv.url(), headers=headers)
            assert r.status_code == status and preset_of(r.headers) == expected


FULL = SecurityHeadersConfig(
    frame_options=FrameOptions.SAMEORIGIN,
    referrer_policy=ReferrerPolicy.SAME_ORIGIN,
    permissions_policy="camera=(self), microphone=(self)",
    content_security_policy="default-src 'self'; object-src 'none'",
    hsts=HSTSConfig(max_age=600),
    extra={"X-XSS-Protection": "0", "Cross-Origin-Opener-Policy": "same-origin"},
)
FULL_HEADERS = {
    "x-content-type-options": ["nosniff"],
    "x-frame-options": ["SAMEORIGIN"],
    "referrer-policy": ["same-origin"],
    "permissions-policy": ["camera=(self), microphone=(self)"],
    "content-security-policy": ["default-src 'self'; object-src 'none'"],
    "x-xss-protection": ["0"],
    "cross-origin-opener-policy": ["same-origin"],
}
HSTS = {"strict-transport-security": ["max-age=600"]}


def full_of(headers: Any) -> dict[str, list[str]]:
    return {name: headers.get_all(name) for name in FULL_HEADERS | HSTS if headers.get_all(name)}


def add_pages(app: Application, form: str) -> None:
    own = {"content-security-policy": "default-src 'none'", "X-XSS-PROTECTION": "1", "referrer-policy": "origin"}

    def page(request: SyncRequest) -> Response:
        return Response(text="x")

    def own_page(request: SyncRequest) -> Response:
        return Response(text="x", headers=own)

    async def async_page(request: AsyncRequest) -> Response:
        return Response(text="x")

    async def async_own_page(request: AsyncRequest) -> Response:
        return Response(text="x", headers=own)

    app.get("/")(async_page if form == "async" else page)
    app.get("/own")(async_own_page if form == "async" else own_page)


FORMS = [(ExecutionMode.AUTO, "async"), (ExecutionMode.AUTO, "sync"), (ExecutionMode.THREADED, "sync")]


@pytest.mark.parametrize(("mode", "form"), FORMS)
@pytest.mark.parametrize("version", ["cleartext", "1.1", "2", "3"])
async def test_every_field(serve, pki, mode, form, version):
    """On the application's responses and the server's own errors; HSTS only on the former, and only over TLS."""
    versions = {"2": HTTPVersion.HTTP_2, "3": HTTPVersion.HTTP_3}
    cfg = ClientConfig(
        trust_env=False,
        tls=pki.client_tls(),
        http3=version == "3",
        http_version=versions.get(version, HTTPVersion.HTTP_1_1),
    )
    app = Application(config=ServerConfig(security_headers=FULL))
    add_pages(app, form)
    options: dict[str, Any] = {} if version == "cleartext" else {"tls": pki.server_tls(), "http3": version == "3"}
    hsts = {} if version == "cleartext" else HSTS
    with serve(app, mode=mode, limits=ServerLimits(max_headers=20), **options) as srv:
        async with AsyncClient(config=cfg) as c:
            url = srv.url(host="localhost")
            for path, status in (("/", 200), ("/missing", 404)):
                r = await c.get(url + path)
                assert r.status_code == status and full_of(r.headers) == FULL_HEADERS | hsts
            r = await c.get(url + "/own")
            assert full_of(r.headers) == FULL_HEADERS | hsts | {
                "content-security-policy": ["default-src 'none'"],
                "x-xss-protection": ["1"],
                "referrer-policy": ["origin"],
            }
            r = await c.get(url, headers=TOO_MANY)
            assert r.status_code == 431 and full_of(r.headers) == FULL_HEADERS


def test_hsts_goes_by_the_connection(serve):
    """What a client or proxy says about the scheme doesn't matter; a value of the response wins."""
    app = Application(config=ServerConfig(security_headers=FULL, trusted_proxies=["127.0.0.1"]))
    add_pages(app, "sync")
    with serve(app) as srv, SyncClient(config=CFG) as c:
        r = c.get(srv.url(), headers={"X-Forwarded-For": "192.0.2.1", "X-Forwarded-Proto": "https"})
    assert r.status_code == 200 and full_of(r.headers) == FULL_HEADERS


def test_own_hsts_wins(serve, pki):
    app = Application(config=ServerConfig(security_headers=FULL))

    @app.get("/")
    def index(request: SyncRequest) -> Response:
        return Response(text="x", headers={"strict-transport-security": "max-age=0"})

    cfg = ClientConfig(trust_env=False, tls=pki.client_tls())
    with serve(app, tls=pki.server_tls()) as srv, SyncClient(config=cfg) as c:
        r = c.get(srv.url(host="localhost"))
    assert r.headers.get_all("strict-transport-security") == ["max-age=0"]


def test_error_headers_win_over_every_field(serve):
    config = ServerConfig(
        security_headers=FULL, error_headers={"content-security-policy": "default-src 'none'", "x-xss-protection": "1"}
    )
    limits = ServerLimits(max_headers=20)
    with serve(Application(config=config), limits=limits) as srv, SyncClient(config=CFG) as c:
        native = c.get(srv.url(), headers=TOO_MANY)
        assert full_of(c.get(srv.url()).headers) == FULL_HEADERS
    assert native.status_code == 431
    assert full_of(native.headers) == FULL_HEADERS | {
        "content-security-policy": ["default-src 'none'"],
        "x-xss-protection": ["1"],
    }


@pytest.mark.parametrize("policy", [*ReferrerPolicy, None])
def test_referrer_policy(policy):
    fields = dict(SecurityHeadersConfig(referrer_policy=policy)._missing([]))
    assert fields.get("Referrer-Policy") == (None if policy is None else policy.value)
    assert fields["X-Content-Type-Options"] == "nosniff" and fields["X-Frame-Options"] == "DENY"


# ------------------------------------------------------------------ the server's own errors
@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("version", ["1.1", "2", "3"])
async def test_native_errors(serve, pki, mode, version):
    http_version = {"1.1": HTTPVersion.HTTP_1_1, "2": HTTPVersion.HTTP_2, "3": HTTPVersion.HTTP_3}[version]
    cfg = ClientConfig(trust_env=False, tls=pki.client_tls(), http3=version == "3", http_version=http_version)
    app = Application(config=ON)
    tls = pki.server_tls()
    with serve(app, mode=mode, tls=tls, http3=version == "3", limits=ServerLimits(max_headers=20)) as srv:
        async with AsyncClient(config=cfg) as c:
            r = await c.get(srv.url(host="localhost"), headers=TOO_MANY)
            assert r.status_code == 431 and preset_of(r.headers) == ONCE
            r = await c.get(srv.url(host="localhost"))  # and the application's on the same protocol
            assert r.status_code == 404 and preset_of(r.headers) == ONCE


@pytest.mark.parametrize(
    ("raw", "status"),
    [
        (b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 9223372036854775808\r\n\r\n", 413),
        (b"GET / HTTP/1.1\r\n\r\n", 400),  # no Host
        (b"GET / HTTP/2.0\r\nHost: x\r\n\r\n", 505),
    ],
)
def test_native_http1_errors(serve, raw, status):
    with serve(Application(config=ON)) as srv:
        head = raw_request(srv.server.addresses[0].port, raw)
    assert head[0].startswith(b"HTTP/1.1 %d " % status)
    for line in (b"X-Content-Type-Options: nosniff", b"Referrer-Policy: no-referrer", b"X-Frame-Options: DENY"):
        assert head.count(line) == 1


def test_error_headers_win_without_duplicates(serve):
    config = ServerConfig(
        security_headers=SecurityHeadersConfig(), error_headers={"x-frame-options": "SAMEORIGIN", "X-Other": "1"}
    )
    # What the application set stays apart from the preset: replace() can still turn that off.
    assert config.error_headers == (("x-frame-options", "SAMEORIGIN"), ("X-Other", "1"))
    app = Application(config=config)
    with serve(app, limits=ServerLimits(max_headers=20)) as srv, SyncClient(config=CFG) as c:
        native, own = c.get(srv.url(), headers=TOO_MANY), c.get(srv.url())
    assert native.status_code == 431 and native.headers["x-other"] == "1"
    assert preset_of(native.headers) == ONCE | {"x-frame-options": ["SAMEORIGIN"]}
    assert own.status_code == 404 and preset_of(own.headers) == ONCE  # error_headers: native errors only


@pytest.mark.parametrize("version", ["1.1", "2", "3"])
async def test_preset_on_top_of_the_largest_error_headers(serve, pki, version):
    http_version = {"1.1": HTTPVersion.HTTP_1_1, "2": HTTPVersion.HTTP_2, "3": HTTPVersion.HTTP_3}[version]
    cfg = ClientConfig(trust_env=False, tls=pki.client_tls(), http3=version == "3", http_version=http_version)
    largest = [(f"X-Sec-{i:02d}", "v" * 100) for i in range(64)]  # as in test_response_prepare.py
    app = Application(config=ServerConfig(security_headers=SecurityHeadersConfig(), error_headers=largest))
    with serve(app, tls=pki.server_tls(), http3=version == "3", limits=ServerLimits(max_headers=20)) as srv:
        async with AsyncClient(config=cfg) as c:
            r = await c.get(srv.url(host="localhost"), headers=TOO_MANY)
    assert r.status_code == 431 and r.headers["x-sec-63"] and preset_of(r.headers) == ONCE


# ------------------------------------------------------------------ WebSockets
@pytest.mark.parametrize("mode", MODES)
def test_websocket_handshakes(serve, mode):
    """Not on the 101; a refused handshake is an ordinary response."""
    app = Application(config=ON)

    @app.websocket("/ws")
    def ws(request: SyncRequest) -> None:
        request.websocket(headers={"X-Own": "1"}).close()

    @app.websocket("/refused")
    def refused(request: SyncRequest) -> None:
        raise HTTPConflict()

    upgrade = (
        b" HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n"
        b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
    )
    origins = WebSocketConfig(allowed_origins={"https://app.example"}, close_timeout=0.2)
    with serve(app, mode=mode, websocket=origins) as srv:
        head = raw_request(srv.server.addresses[0].port, b"GET /ws" + upgrade)
        assert head[0].startswith(b"HTTP/1.1 101 ") and b"X-Own: 1" in head
        assert not any(line.split(b":")[0].lower().decode() in PRESET for line in head)
        url = srv.url().replace("http", "ws")
        with SyncClient(config=CFG) as c:
            for path, headers, status in (("/refused", {}, 409), ("/ws", {"Origin": "https://evil.example"}, 403)):
                with pytest.raises(WebSocketHandshakeError) as info, c.websocket(url + path, headers=headers):
                    pass
                assert info.value.status_code == status and preset_of(info.value.headers) == ONCE


# ------------------------------------------------------------------ ProxyResponse
@pytest.mark.parametrize("form", ["async", "sync"])
def test_proxied_responses(serve, form):
    """The upstream's own headers are explicit ones; its refusal of a WebSocket is an ordinary response."""
    upstream = Application()

    @upstream.get("/")
    def index(request: SyncRequest) -> Response:
        return Response(text="x", headers={"X-Frame-Options": "SAMEORIGIN"})

    @upstream.websocket("/ws")
    def ws(request: SyncRequest) -> None:
        request.websocket().close()

    app = Application(config=ON)
    with serve(upstream) as up, SyncClient(config=CFG) as client:

        def answer(request: Request) -> ProxyResponse:
            return ProxyResponse(client, up.url() + request.path)

        async def async_handler(request: AsyncRequest) -> ProxyResponse:
            return answer(request)

        def sync_handler(request: SyncRequest) -> ProxyResponse:
            return answer(request)

        app.route("GET", "/{tail:.*}")(async_handler if form == "async" else sync_handler)
        mode = ExecutionMode.AUTO if form == "async" else ExecutionMode.THREADED
        with serve(app, mode=mode) as srv, SyncClient(config=CFG) as c:
            r = c.get(srv.url() + "/")
            assert r.status_code == 200
            assert preset_of(r.headers) == ONCE | {"x-frame-options": ["SAMEORIGIN"]}
            assert preset_of(c.get(srv.url() + "/missing").headers) == ONCE
            url = srv.url().replace("http", "ws")
            with pytest.raises(WebSocketHandshakeError) as info, c.websocket(url + "/missing"):
                pass
            assert info.value.status_code == 404 and preset_of(info.value.headers) == ONCE


# ------------------------------------------------------------------ configuration
def test_config():
    preset = SecurityHeadersConfig()
    assert preset.frame_options is FrameOptions.DENY
    assert preset == SecurityHeadersConfig(frame_options=FrameOptions.DENY)
    with pytest.raises(FrozenInstanceError):
        preset.frame_options = None  # type: ignore[misc]
    assert ServerConfig().security_headers is None
    assert ServerConfig().to_native().error_headers == []


@pytest.mark.parametrize("bad", ["DENY", "", "DENY\r\nX: 1", False, ["DENY"]])
def test_invalid_frame_options(bad):
    with pytest.raises(TypeError, match="frame_options"):
        SecurityHeadersConfig(frame_options=bad)


@pytest.mark.parametrize("bad", [True, False, {"frame_options": "DENY"}, SecurityHeadersConfig])
def test_preset_must_be_a_config(bad):
    with pytest.raises(TypeError, match="security_headers"):
        ServerConfig(security_headers=bad)


def test_config_of_every_field():
    preset = SecurityHeadersConfig()
    assert preset.referrer_policy is ReferrerPolicy.NO_REFERRER
    assert preset.permissions_policy is preset.content_security_policy is preset.hsts is None and preset.extra == ()
    assert preset._missing([], tls=True) == [(k, v) for k, v in preset._missing([])]
    assert len(preset._missing([])) == 3
    assert FULL.extra == (("X-XSS-Protection", "0"), ("Cross-Origin-Opener-Policy", "same-origin"))
    pairs = replace(FULL, extra=list(FULL.extra))
    assert pairs == FULL and hash(pairs) == hash(FULL)
    changed = replace(FULL, content_security_policy=None, hsts=None)
    assert "Content-Security-Policy" not in dict(changed._missing([], tls=True))
    assert "Strict-Transport-Security" not in dict(changed._missing([], tls=True))
    assert "_plain" not in repr(FULL)


@pytest.mark.parametrize("bad", ["same-origin", "", True, ["no-referrer"], FrameOptions.DENY])
def test_invalid_referrer_policy(bad):
    with pytest.raises(TypeError, match="referrer_policy"):
        SecurityHeadersConfig(referrer_policy=bad)


@pytest.mark.parametrize("option", ["permissions_policy", "content_security_policy"])
def test_invalid_policies(option):
    for bad in ("", " x", "x ", "a\r\nX: 1", "default-src 'self';\n img-src *", "caf\xe9", "a\0b"):
        with pytest.raises(ValueError, match=option):
            SecurityHeadersConfig(**{option: bad})
    for wrong in (b"x", 1, ["x"], {"camera": "self"}):
        with pytest.raises(TypeError, match=option):
            SecurityHeadersConfig(**{option: wrong})


@pytest.mark.parametrize(
    ("extra", "message"),
    [
        ({"X Y": "1"}, "invalid header name"),
        ({"X-Y": "1\r\nX-Z: 2"}, "invalid value"),
        ({"X-Y": 1}, "invalid value"),
        ({"Content-Length": "0"}, "set by the server"),
        ({"content-security-policy": "x"}, "with content_security_policy"),
        ({"PERMISSIONS-POLICY": "x"}, "with permissions_policy"),
        ({"Referrer-Policy": "origin"}, "with referrer_policy"),
        ({"X-Frame-Options": "DENY"}, "with frame_options"),
        ({"Strict-Transport-Security": "max-age=1"}, "with hsts"),
        ({"X-Content-Type-Options": "nosniff"}, "always 'nosniff'"),
        ([("X-Y", "1"), ("x-y", "2")], "twice"),
        ({f"X-{i}": "1" for i in range(65)}, "at most 64"),
        ({"X-Y": "v" * 8192}, "at most 8192"),
    ],
)
def test_invalid_extra(extra, message):
    with pytest.raises(ValueError, match=message):
        SecurityHeadersConfig(extra=extra)


@pytest.mark.parametrize("extra", ["X-Y: 1", [("X-Y",)], [["X-Y", "1"]]])
def test_extra_must_be_pairs(extra):
    with pytest.raises(TypeError, match="extra"):
        SecurityHeadersConfig(extra=extra)


def test_the_whole_preset_has_a_limit():
    half = "v" * 5000
    SecurityHeadersConfig(content_security_policy=half)
    with pytest.raises(ValueError, match=r"security_headers: .* at most 8192"):
        SecurityHeadersConfig(content_security_policy=half, permissions_policy=half)


@pytest.mark.parametrize("version", ["1.1", "2", "3"])
async def test_the_largest_preset_and_error_headers(serve, pki, version):
    http_version = {"1.1": HTTPVersion.HTTP_1_1, "2": HTTPVersion.HTTP_2, "3": HTTPVersion.HTTP_3}[version]
    cfg = ClientConfig(trust_env=False, tls=pki.client_tls(), http3=version == "3", http_version=http_version)
    csp = "v" * 8000
    config = ServerConfig(
        security_headers=SecurityHeadersConfig(content_security_policy=csp), error_headers={"X-Large": "v" * 8000}
    )
    with serve(
        Application(config=config), tls=pki.server_tls(), http3=version == "3", limits=ServerLimits(max_headers=20)
    ) as srv:
        async with AsyncClient(config=cfg) as c:
            r = await c.get(srv.url(host="localhost"), headers=TOO_MANY)
            assert r.status_code == 431 and len(r.headers["x-large"]) == 8000
            assert r.headers["content-security-policy"] == csp
            r = await c.get(srv.url(host="localhost"))
            assert r.status_code == 404 and r.headers["content-security-policy"] == csp


# ------------------------------------------------------------------ HSTS
@pytest.mark.parametrize(
    ("config", "value"),
    [
        (HSTSConfig(), "max-age=31536000"),
        (HSTSConfig(max_age=0), "max-age=0"),
        (HSTSConfig(max_age=300, include_subdomains=True), "max-age=300; includeSubDomains"),
        (HSTSConfig(include_subdomains=True, preload=True), "max-age=31536000; includeSubDomains; preload"),
    ],
)
def test_hsts_values(config, value):
    preset = SecurityHeadersConfig(hsts=config)
    assert dict(preset._missing([], tls=True))["Strict-Transport-Security"] == value
    assert "Strict-Transport-Security" not in dict(preset._missing([]))


def test_invalid_hsts():
    with pytest.raises(ValueError, match="max_age"):
        HSTSConfig(max_age=-1)
    for bad in (True, 1.5, "300", None):
        with pytest.raises(TypeError, match="max_age"):
            HSTSConfig(max_age=bad)  # type: ignore[arg-type]
    for name in ("include_subdomains", "preload"):
        with pytest.raises(TypeError, match=name):
            HSTSConfig(**{name: 1})
    for options in ({}, {"include_subdomains": True, "max_age": 300}, {"max_age": 31536000}):
        with pytest.raises(ValueError, match="preload needs"):
            HSTSConfig(preload=True, **options)
    for wrong in (True, 300, "max-age=300", HSTSConfig):
        with pytest.raises(TypeError, match="hsts"):
            SecurityHeadersConfig(hsts=wrong)  # type: ignore[arg-type]
