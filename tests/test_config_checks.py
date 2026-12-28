"""Settings that could only fail later, or silently not apply, are refused when the config is made."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import math
import socket
from dataclasses import fields, is_dataclass, replace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from wirehawk import InvalidRequestError, TransportError, _core
from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion, Limits, ProxyConfig, SyncClient
from wirehawk.json import JSONCodec
from wirehawk.tls import ClientAuth, TLSConfig
from wirehawk.web import (
    Application,
    AsyncRequest,
    AsyncServer,
    ExecutionConfig,
    ExecutionMode,
    HardenedServerConfig,
    HTTP1Config,
    HTTP2Config,
    HTTP3Config,
    ListenConfig,
    Response,
    ServerConfig,
    ServerLimits,
    ServerTimeouts,
    SyncRequest,
    SyncServer,
    WorkersConfig,
)
from wirehawk.websocket import WebSocketConfig

NO_H1 = HTTP1Config(enabled=False)
NO_H2 = HTTP2Config(enabled=False)
NO_H2C = HTTP2Config(cleartext=False)
PIN = "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="


def make_app(mode: ExecutionMode = ExecutionMode.AUTO) -> Application:
    app = Application()
    if mode is ExecutionMode.THREADED:

        @app.get("/")
        def index(request: SyncRequest) -> Response:
            return Response(text=request.http_version)

    else:

        @app.get("/")
        async def index_async(request: AsyncRequest) -> Response:
            return Response(text=request.http_version)

    return app


# ------------------------------------------------- a listener without a protocol
PLAIN = ListenConfig(host="127.0.0.1", port=8080)


@pytest.mark.parametrize("http2", [NO_H2C, HTTP2Config(enabled=False, cleartext=True)])
def test_plaintext_listener_without_a_protocol(pki, http2):
    secure = ListenConfig(host="127.0.0.1", port=8443, tls=pki.server_tls(), http3=True)
    with pytest.raises(ValueError, match=r"listen\[1\] \(127\.0\.0\.1:8080\): .*http1.*http2\.cleartext") as info:
        ServerConfig(listen=(secure, PLAIN), http1=NO_H1, http2=http2)
    assert "all HTTP versions are disabled" not in str(info.value)


def test_tls_listener_without_a_protocol(pki):
    h3 = ListenConfig(host="::1", port=8443, tls=pki.server_tls(), http3=True)
    # The other listener's HTTP/3 doesn't help this one.
    with pytest.raises(ValueError, match=r"listen\[1\] \(\[::1\]:9443\): .*http1.*http2.*http3=True"):
        ServerConfig(listen=(h3, replace(h3, port=9443, http3=False)), http1=NO_H1, http2=NO_H2)


def test_all_versions_disabled_keeps_its_error(pki):
    for listen in (PLAIN, ListenConfig(tls=pki.server_tls())):
        with pytest.raises(ValueError, match=r"^all HTTP versions are disabled$"):
            ServerConfig(listen=(listen,), http1=NO_H1, http2=NO_H2)


def test_listeners_with_a_protocol(pki):
    secure = ListenConfig(tls=pki.server_tls())
    h3 = replace(secure, http3=True)
    ServerConfig(listen=(PLAIN,), http1=NO_H1)  # h2c only
    ServerConfig(listen=(PLAIN,), http2=NO_H2)
    ServerConfig(listen=(PLAIN, secure, h3), http2=NO_H2C)
    ServerConfig(listen=(secure, h3), http1=NO_H1, http2=NO_H2C)
    ServerConfig(listen=(h3, h3), http1=NO_H1, http2=NO_H2)


@pytest.mark.parametrize("mode", ExecutionMode)
def test_http3_only_listener_serves_and_keeps_its_tcp_port(serve, pki, mode):
    cfg = ClientConfig(trust_env=False, tls=pki.client_tls(), http_version=HTTPVersion.HTTP_3, http3=True)
    with (
        serve(make_app(mode), mode=mode, tls=pki.server_tls(), http3=True, http1=NO_H1, http2=NO_H2) as srv,
        SyncClient(config=cfg) as c,
    ):
        assert c.get(srv.url(host="localhost") + "/").text == "HTTP/3"
        with socket.socket() as s, pytest.raises(OSError):
            s.bind(("127.0.0.1", srv.server.addresses[0].port))
        tcp = replace(cfg, http_version=HTTPVersion.HTTP_1_1, http3=False)
        with SyncClient(config=tcp) as c1, pytest.raises(TransportError):
            c1.get(srv.url(host="localhost") + "/")


async def test_h2c_only_listener_refuses_http1():
    config = ServerConfig(listen=(ListenConfig(port=0),), http1=NO_H1)
    server = AsyncServer(make_app(), config)
    await server.start()
    try:
        url = server.addresses[0].url + "/"
        async with AsyncClient(config=ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_2)) as c:
            assert (await c.get(url)).text == "HTTP/2"
        async with AsyncClient(config=ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_1_1)) as c:
            with pytest.raises(TransportError):
                await c.get(url)
    finally:
        await server.stop()


# ----------------------------------------------------------- pins are for clients
def test_server_refuses_pins(pki):
    pinned = replace(pki.server_tls(client_auth=ClientAuth.REQUIRED), pinned_sha256=[PIN])  # role unknown: fine
    with pytest.raises(ValueError, match=r"pinned_sha256 .*client.*ca_file"):
        ListenConfig(tls=pinned)
    for quic in (False, True):
        with pytest.raises(ValueError, match="pinned_sha256"):
            pinned.to_native(server=True, quic=quic)
        with pytest.raises(ValueError, match="pinned_sha256"):
            pinned.build(server=True, quic=quic)
    assert pinned.to_native(server=False).pins_sha256 == [PIN]
    pinned.build(server=False)


def test_refused_pins_say_the_same_everywhere(pki):
    pinned = replace(pki.server_tls(), pinned_sha256=[PIN])
    message = "pinned_sha256 is for clients only: a server verifies client certificates with ca_file and client_auth"
    for refuse in (
        lambda: ListenConfig(tls=pinned),
        lambda: ListenConfig(tls=pinned, http3=True),
        lambda: pinned.to_native(server=True),
        lambda: pinned.build(server=True),
    ):
        with pytest.raises(ValueError) as info:
            refuse()
        assert type(info.value) is ValueError
        assert str(info.value) == message
    # A listener names a missing certificate first.
    with pytest.raises(ValueError, match="server TLS needs a certificate"):
        ListenConfig(tls=TLSConfig(pinned_sha256=[PIN]))


def test_native_server_context_refuses_pins(pki):
    options = pki.server_tls().to_native(server=True)
    _core.TlsContext.create(options)
    options.pins_sha256 = [PIN]
    with pytest.raises(InvalidRequestError, match="pins are not supported on a server"):
        _core.TlsContext.create(options)


def test_mutual_tls_without_pins_still_works(serve, pki):
    with serve(make_app(), tls=pki.server_tls(client_auth=ClientAuth.REQUIRED)) as srv:
        url = srv.url(host="localhost") + "/"
        with SyncClient(config=ClientConfig(trust_env=False, tls=pki.client_tls(with_cert=True))) as c:
            assert c.get(url).status_code == 200
        with (
            SyncClient(config=ClientConfig(trust_env=False, tls=pki.client_tls())) as c,
            pytest.raises(TransportError),
        ):
            c.get(url)


def test_client_pins_still_work(serve, pki):
    key = x509.load_pem_x509_certificate(pki.server_cert.read_bytes()).public_key()
    spki = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    good = base64.b64encode(hashlib.sha256(spki).digest()).decode()
    with serve(make_app(), tls=pki.server_tls()) as srv:
        url = srv.url(host="localhost") + "/"
        for pins, ok in (((good,), True), ((PIN,), False)):
            tls = replace(pki.client_tls(), pinned_sha256=pins)
            with SyncClient(config=ClientConfig(trust_env=False, tls=tls)) as c:
                if ok:
                    assert c.get(url).status_code == 200
                else:
                    with pytest.raises(TransportError):
                        c.get(url)


# ------------------------------------------------------------- finite durations
DURATIONS = [
    *(
        (ServerTimeouts, name, zero)
        for name, zero in {
            "keepalive": False,
            "request_header": False,
            "body_read": False,
            "body_total": False,
            "write": False,
            "tls_handshake": False,
            "shutdown_grace": True,
        }.items()
    ),
    (HTTP3Config, "idle_timeout", False),
    *(
        (WorkersConfig, name, True)
        for name in ("restart_backoff", "restart_backoff_max", "restart_reset_after", "kill_after")
    ),
    (WebSocketConfig, "write_timeout", True),
    (WebSocketConfig, "ping_interval", True),
    (WebSocketConfig, "ping_timeout", False),
    (WebSocketConfig, "close_timeout", True),
    (Limits, "h3_idle_timeout", True),
]


@pytest.mark.parametrize(("cls", "name", "zero"), DURATIONS)
def test_durations(cls, name, zero):
    for value in (math.nan, math.inf, -math.inf, 10**400, 10**5000):
        with pytest.raises(ValueError, match=f"{name} must be a finite number of seconds"):
            cls(**{name: value})
    for value in (-1, -0.5, -(10**400)):
        with pytest.raises(ValueError, match=name):
            cls(**{name: value})
    if zero:
        assert getattr(cls(**{name: 0}), name) == 0
    else:
        with pytest.raises(ValueError, match=f"{name} must be > 0"):
            cls(**{name: 0})
    for value in (1, 30, 0.001, 10**9, 1.7e308):
        assert getattr(cls(**{name: value}), name) == value


def test_websocket_durations_can_be_off():
    native = WebSocketConfig(write_timeout=None, ping_interval=None).to_native()
    assert native.write_timeout == native.ping_interval == 0


def test_large_counts_are_no_durations():
    assert ServerLimits(max_body_size=10**400).max_body_size == 10**400


def test_websocket_config_of_both_client_forms_and_the_server(serve):
    """Long finite durations work in every place that takes a WebSocketConfig."""
    ws = WebSocketConfig(write_timeout=10**9, ping_interval=10**9, ping_timeout=10**9, close_timeout=10**9)
    app = Application()

    @app.websocket("/ws")
    async def echo(request: AsyncRequest) -> None:
        session = await request.websocket()
        async for message in session:
            await session.send_text(message.data)

    with serve(app, websocket=ws) as srv, SyncClient(config=ClientConfig(trust_env=False, websocket=ws)) as c:
        with c.websocket(srv.url() + "/ws") as session:
            session.send_text("hi")
            assert session.receive_text(timeout=5) == "hi"


async def test_websocket_config_async(serve):
    ws = WebSocketConfig(write_timeout=None, ping_interval=0, ping_timeout=10**9, close_timeout=10**9)
    app = Application()

    @app.websocket("/ws")
    def echo(request: SyncRequest) -> None:
        session = request.websocket()
        for message in session:
            session.send_text(message.data)

    with serve(app, websocket=ws) as srv:
        async with AsyncClient(config=ClientConfig(trust_env=False)) as c:
            async with await c.websocket(srv.url() + "/ws", config=ws) as session:
                await session.send_text("hi")
                assert await session.receive_text(timeout=5) == "hi"


def test_negative_websocket_write_timeout():
    """Refused when the config is made, so before any client or server uses it."""
    with pytest.raises(ValueError, match=r"^write_timeout must be >= 0, got -1$"):
        WebSocketConfig(write_timeout=-1)


@pytest.mark.parametrize("off", [None, 0])
async def test_websocket_write_timeout_of_both_client_forms(serve, off):
    """``None`` and 0 turn it off, in the client's config and in the socket's own."""
    ws = WebSocketConfig(write_timeout=off)
    app = Application()

    @app.websocket("/ws")
    async def echo(request: AsyncRequest) -> None:
        session = await request.websocket()
        async for message in session:
            await session.send_text(message.data)

    def echo_sync(url: str) -> None:
        with SyncClient(config=ClientConfig(trust_env=False, websocket=ws)) as c:
            for config in (None, ws):  # the client's, and the socket's own
                with c.websocket(url, config=config) as session:
                    session.send_text("hi")
                    assert session.receive_text(timeout=5) == "hi"

    with serve(app) as srv:
        url = srv.url() + "/ws"
        await asyncio.to_thread(echo_sync, url)
        async with AsyncClient(config=ClientConfig(trust_env=False, websocket=ws)) as c:
            for config in (None, ws):
                async with await c.websocket(url, config=config) as session:
                    await session.send_text("hi")
                    assert await session.receive_text(timeout=5) == "hi"


# ----------------------------------------------------------------- server_header
@pytest.mark.parametrize("value", ["a\r\nX-Evil: 1", "a\nb", "a\x00", " a", "a ", "a\x7f", "caf\xe9", " ", b"x", None])
def test_invalid_server_header(value):
    with pytest.raises(ValueError, match="server_header"):
        ServerConfig(server_header=value)


@pytest.mark.parametrize("mode", ExecutionMode)
@pytest.mark.parametrize("value", ["", "x", "my server/1.0 (test)"])
def test_server_header(value, mode):
    config = ServerConfig(listen=(ListenConfig(port=0),), execution=ExecutionConfig(mode=mode), server_header=value)
    server = SyncServer(make_app(mode), config)
    server.start()
    try:
        with SyncClient(config=ClientConfig(trust_env=False)) as c:
            assert c.get(server.addresses[0].url + "/").headers.get("server") == (value or None)
    finally:
        server.stop()


SECTIONS = {
    "limits": "ServerLimits",
    "timeouts": "ServerTimeouts",
    "http1": "HTTP1Config",
    "http2": "HTTP2Config",
    "http3": "HTTP3Config",
    "execution": "ExecutionConfig",
    "workers": "WorkersConfig",
    "compression": "CompressionConfig",
    "access_log": "AccessLogConfig",
    "websocket": "WebSocketConfig",
    "json": "JSONCodec",
}


@pytest.mark.parametrize("config", [ServerConfig, HardenedServerConfig])
@pytest.mark.parametrize("bad", [None, "threaded", {}, ServerConfig], ids=["none", "str", "dict", "class"])
@pytest.mark.parametrize(("section", "expected"), SECTIONS.items())
def test_a_section_must_be_its_config(config, bad, section, expected):
    with pytest.raises(TypeError, match=f"^{section} must be an? {expected}, not {type(bad).__name__}$"):
        config(**{section: bad})


CLIENT_SECTIONS = {
    "timeout": "Timeout",
    "limits": "Limits",
    "tls": "TLSConfig",
    "redirects": "RedirectConfig",
    "retries": "RetryConfig",
    "websocket": "WebSocketConfig",
    "json": "JSONCodec",
}


class NoCodec:
    """Has the methods of a codec, but is none."""

    dumps = loads = staticmethod(str)


@pytest.mark.parametrize("bad", [None, "x", {}, ClientConfig, NoCodec()], ids=["none", "str", "dict", "class", "duck"])
@pytest.mark.parametrize(("section", "expected"), CLIENT_SECTIONS.items())
def test_a_client_section_must_be_its_config(bad, section, expected):
    message = f"^{section} must be an? {expected}, not {type(bad).__name__}$"
    with pytest.raises(TypeError, match=message):
        ClientConfig(**{section: bad})
    if section != "timeout":  # as an option of the client it may be a number or None, too
        for client in (SyncClient, AsyncClient):
            with pytest.raises(TypeError, match=message):
                client(**{section: bad})


@pytest.mark.parametrize("client", [SyncClient, AsyncClient])
@pytest.mark.parametrize("bad", [None, "x", {}, ClientConfig], ids=["none", "str", "dict", "class"])
@pytest.mark.parametrize(
    ("section", "expected", "short"),
    [
        ("tls", "TLSConfig", {"verify": False}),
        ("tls", "TLSConfig", {"cert": "client.pem"}),
        ("redirects", "RedirectConfig", {"follow_redirects": True}),
        ("redirects", "RedirectConfig", {"max_redirects": 3}),
    ],
    ids=["verify", "cert", "follow_redirects", "max_redirects"],
)
def test_a_short_form_does_not_hide_the_wrong_section(client, bad, section, expected, short):
    """The short form changes the section, whichever of the two comes first."""
    message = f"^{section} must be a {expected}, not {type(bad).__name__}$"
    for options in ({section: bad, **short}, {**short, section: bad}):
        with pytest.raises(TypeError, match=message):
            client(**options)


def test_a_proxy_must_be_its_config():
    assert ClientConfig(proxy=None).proxy is None
    for proxy in ("http://user:hunter2@proxy.example", {"url": "http://user:hunter2@proxy.example"}):
        with pytest.raises(TypeError, match=f"^proxy must be a ProxyConfig, not {type(proxy).__name__}$"):
            ClientConfig(proxy=proxy)  # type: ignore[arg-type]
    # As an option of the client a URL is fine.
    with SyncClient(proxy="http://user:hunter2@proxy.example") as client:
        assert isinstance(client.config.proxy, ProxyConfig)


def test_a_section_may_be_a_subclass():
    class Codec(JSONCodec):
        __slots__ = ()

    codec = Codec()
    assert ClientConfig(json=codec).json is codec
    assert ServerConfig(json=codec).json is codec


def test_every_client_section_is_checked():
    made = {f.name for f in fields(ClientConfig) if f.init and is_dataclass(getattr(ClientConfig(), f.name))}
    assert made == set(CLIENT_SECTIONS)


def test_every_section_is_checked():
    made = {f.name for f in fields(ServerConfig) if f.init and is_dataclass(getattr(ServerConfig(), f.name))}
    assert made == set(SECTIONS)


@pytest.mark.parametrize("config", [ServerConfig, HardenedServerConfig])
def test_listen_holds_listen_configs(config):
    with pytest.raises(TypeError, match=r"^listen must be a sequence of ListenConfig, not ListenConfig$"):
        config(listen=ListenConfig())
    with pytest.raises(TypeError, match=r"^listen must be a sequence of ListenConfig, not str$"):
        config(listen="127.0.0.1:8080")
    with pytest.raises(TypeError, match=r"^listen\[1\] must be a ListenConfig, not int$"):
        config(listen=[ListenConfig(), 8080])
