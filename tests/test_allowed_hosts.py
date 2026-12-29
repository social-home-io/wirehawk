"""``ServerConfig.allowed_hosts``: which hosts a request may name, checked in the core for every HTTP version."""

from __future__ import annotations

import socket
import tempfile
from typing import Any

import pytest
from wirehawk.client import ClientConfig, HTTPVersion, SyncClient
from wirehawk.web import (
    AdoptedListenConfig,
    Application,
    AsyncRequest,
    ExecutionMode,
    HardenedServerConfig,
    HostGroup,
    Request,
    Response,
    SecurityEvent,
    SecurityPolicy,
    ServerConfig,
    SyncRequest,
    UnixListenConfig,
    WebSocketConfig,
)

AUTO, THREADED = ExecutionMode.AUTO, ExecutionMode.THREADED
forms = pytest.mark.parametrize(
    ("mode", "is_async"),
    [
        pytest.param(AUTO, True, id="auto-async"),
        pytest.param(AUTO, False, id="auto-sync"),
        pytest.param(THREADED, False, id="threaded"),
    ],
)


def make_app(is_async: bool, calls: list[str], **config: Any) -> Application:
    app = Application(config=ServerConfig(**config))

    def run(request: Request) -> Response:
        calls.append(request.host)
        return Response(text=request.host)

    async def async_handler(request: AsyncRequest) -> Response:
        return run(request)

    def sync_handler(request: SyncRequest) -> Response:
        return run(request)

    app.add_route("*", "/", async_handler if is_async else sync_handler)
    return app


def exchange(sock: socket.socket, request: str) -> tuple[int, bytes]:
    """Send ``request``; the status and all bytes until the server closes."""
    sock.settimeout(5)
    sock.sendall(request.encode("latin-1"))
    out = b""
    while chunk := sock.recv(65536):
        out += chunk
    return int(out.split(b" ", 2)[1]), out


def ask(port: int, host: str | None, *, target: str = "/", version: str = "1.1") -> int:
    line = "" if host is None else f"Host: {host}\r\n"
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        return exchange(s, f"GET {target} HTTP/{version}\r\n{line}Connection: close\r\n\r\n")[0]


@forms
def test_only_listed_hosts_reach_the_application(serve, mode, is_async) -> None:
    calls: list[str] = []
    app = make_app(
        is_async, calls, allowed_hosts=["App.example", "*.dev.example", "192.0.2.7", "::1", "bücher.example"]
    )
    allowed = [
        "app.example",
        "APP.EXAMPLE",
        "app.example.",
        "app.example:8080",
        "a.dev.example",
        "a.b.dev.example:1",
        "192.0.2.7:80",
        "192.0.2.7.",
        "[::1]",
        "[::1]:8443",
        "xn--bcher-kva.example",
    ]
    refused = [
        "evil.example",
        "app.example.evil.example",
        "evilapp.example",
        "x.app.example",
        "dev.example",
        ".dev.example",
        "evildev.example",
        "app.example..",
        "app.example:80:80",
        "app.example:x",
        "app.example,evil.example",
        "192.0.2.8",
        "[::2]",
        "[::1]evil",
        "[::1",
        "::1",
        ".",
        "*.dev.example",
        "a.*.dev.example",
        "a..dev.example",
        "evil.example,x.dev.example",
        "evil.example;.dev.example",
        "%61.dev.example",
        "a." * 5000 + "dev.example",
        "",
    ]
    with serve(app, mode=mode) as srv:
        port = srv.server.addresses[0].port
        assert [ask(port, host) for host in allowed] == [200] * len(allowed)
        assert len(calls) == len(allowed)
        assert {host: ask(port, host) for host in refused} == dict.fromkeys(refused, 421)
        assert ask(port, None, version="1.0") == 421  # names no host
        # The authority of an absolute-form target replaces Host (RFC 9112 3.2.2).
        assert ask(port, "app.example", target="http://evil.example/") == 421
        assert ask(port, "evil.example", target="http://app.example/") == 200
        assert len(calls) == len(allowed) + 1


def test_the_application_hears_nothing_of_a_refused_request(serve, caplog) -> None:
    events: list[Any] = []
    app = Application(config=ServerConfig(allowed_hosts=["app.example"]), on_security_event=events.append)
    with caplog.at_level("INFO"), serve(app) as srv:
        assert ask(srv.server.addresses[0].port, "app.example") == 404
        logged = len(caplog.records)
        assert ask(srv.server.addresses[0].port, "evil.example") == 421
        assert logged and len(caplog.records) == logged and not events


@pytest.mark.parametrize("version", [HTTPVersion.HTTP_1_1, HTTPVersion.HTTP_2, HTTPVersion.HTTP_3])
def test_every_http_version_is_checked(serve, pki, version) -> None:
    calls: list[str] = []
    app = make_app(True, calls, allowed_hosts=["localhost"], error_headers={"X-Frame-Options": "DENY"})
    h3 = version is HTTPVersion.HTTP_3
    config = ClientConfig(trust_env=False, tls=pki.client_tls(), http3=h3, http_version=version)
    with serve(app, tls=pki.server_tls(), http3=h3) as srv, SyncClient(config=config) as c:
        assert c.get(srv.url(host="localhost")).status_code == 200
        r = c.post(srv.url(host="127.0.0.1"), content=b"x" * 1000)
        assert (r.status_code, r.headers["x-frame-options"]) == (421, "DENY")
        assert "127.0.0.1" not in r.text
        assert c.get(srv.url(host="localhost")).status_code == 200
    assert len(calls) == 2


def test_a_websocket_handshake_is_checked(serve) -> None:
    # The client below never answers the server's close: don't wait for it as long as its reads do.
    websocket = WebSocketConfig(close_timeout=0.1)
    app = Application(config=ServerConfig(allowed_hosts=["app.example"], websocket=websocket))

    @app.websocket("/")
    async def ws(request: AsyncRequest) -> None:
        await request.websocket()

    upgrade = (
        "GET / HTTP/1.1\r\nHost: {}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
    )
    with serve(app) as srv:
        for host, status in (("app.example", 101), ("evil.example", 421)):
            with socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), timeout=5) as s:
                assert exchange(s, upgrade.format(host))[0] == status


def test_an_adopted_listener_is_no_exception(serve) -> None:
    app = make_app(True, [], allowed_hosts=["app.example"])
    with serve(app) as srv:
        listener = srv.server.start_adopted_listener(AdoptedListenConfig(name="tunnel"))
        for host, status in (("app.example", 200), ("evil.example", 421)):
            ours, theirs = socket.socketpair()
            with ours:
                srv.server.adopt_connection(listener, theirs, remote_address="203.0.113.7")
                assert exchange(ours, f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")[0] == status


def test_an_ipv6_address_is_compared_as_browsers_write_it(serve) -> None:
    """They write an IPv4-mapped address in hex, unlike ``ipaddress``."""
    app = make_app(True, [], allowed_hosts=["::ffff:192.0.2.1", "2001:DB8:0::1"])
    with serve(app) as srv:
        for host in ("[::ffff:c000:201]", "[2001:db8::1]"):
            assert ask(srv.server.addresses[0].port, host) == 200


def test_a_unix_listener_is_no_exception(serve) -> None:
    app = make_app(True, [], allowed_hosts=["app.example"])
    # Not tmp_path: on macOS it is too long for a socket's address.
    with tempfile.TemporaryDirectory(prefix="wh-") as directory, serve(app) as srv:
        path = f"{directory}/s"
        srv.server.start_unix_listener(UnixListenConfig(path=path))
        for host, status in (("app.example", 200), ("localhost", 421)):
            with socket.socket(socket.AF_UNIX) as s:
                s.connect(path)
                assert exchange(s, f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")[0] == status


@pytest.mark.parametrize("config", [ServerConfig(), HardenedServerConfig(public_origin="https://app.example")])
def test_it_is_off_by_default(serve, config) -> None:
    assert config.allowed_hosts is None
    app = make_app(True, [])
    app.config = config
    with serve(app) as srv:
        assert ask(srv.server.addresses[0].port, "evil.example") == 200


def test_the_hosts_are_normalized() -> None:
    hosts = ["App.Example.", "app.example", "*.Dev.example", "BÜCHER.example", "::1", "[0:0::1]", "192.0.2.7"]
    hosts += ["192.0.2.7.", "[::1]."]
    config = ServerConfig(allowed_hosts=hosts)
    hosts.clear()
    assert config.allowed_hosts == ("app.example", "*.dev.example", "xn--bcher-kva.example", "[::1]", "192.0.2.7")


@pytest.mark.parametrize(
    "host",
    [
        "",
        ".",
        "*",
        "*.",
        "*example",
        "a.*.example",
        "*.*.example",
        "*.192.0.2.7",
        "*.[::1]",
        "app.example:443",
        "[::1]:443",
        "https://app.example",
        "app.example/path",
        "ann@app.example",
        "a b",
        "10.0.0.0/8",
        "fe80::1%eth0",
        "[fe80::1%25eth0]",
        "2001:db8::1%",
        "127.1",
        "[::1",
        "::1]",
        "[[::1]]",
        "[192.0.2.7]",
        "192.0.2.7..",
        "[::1]..",
        "app.example..",
        "a" * 64 + ".example",
        "xn--.example",
        "xn--zzzzzz99999.example",
        "xn--app-.example",
        "a." * 130 + "b",
        "*." + "a." * 126 + "b",
    ],
)
def test_what_names_no_host_is_refused(host) -> None:
    with pytest.raises(ValueError, match="allowed_hosts"):
        ServerConfig(allowed_hosts=[host])


def test_the_errors_say_what_to_write() -> None:
    for host, hint in [
        ("app.example:443", "leave out scheme and port"),
        ("fe80::1%eth0", "zone"),
        ("2001:db8::1%", "zone"),
        ("*.192.0.2.7.", "no names below"),
        ("a" * 64 + ".example", "63"),
        ("xn--zzzzzz99999.example", "address bar"),
        ("127.1", "address bar"),
        ("a." * 130 + "b", "253"),
    ]:
        with pytest.raises(ValueError, match=hint) as error:
            ServerConfig(allowed_hosts=[host])
        assert "http://" not in str(error.value)


def test_wrong_types_and_an_empty_list_are_refused() -> None:
    with pytest.raises(TypeError, match="allowed_hosts must be a collection of strings and HostGroup members"):
        ServerConfig(allowed_hosts="app.example")
    with pytest.raises(TypeError, match="allowed_hosts: expected a string"):
        ServerConfig(allowed_hosts=[1])  # type: ignore[list-item]
    with pytest.raises(ValueError, match="allowed_hosts is empty"):
        ServerConfig(allowed_hosts=())


ADDRESSES = HostGroup.IP_ADDRESSES


@forms
def test_every_ip_address(serve, mode, is_async) -> None:
    """In the spelling that browsers send. What only a resolver takes for an address is a name."""
    calls: list[str] = []
    app = make_app(is_async, calls, allowed_hosts=["app.local", ADDRESSES])
    allowed = [
        "app.local",
        "192.168.1.20",
        "192.168.1.20:8080",
        "192.168.1.20.",
        "[fd00::1]",
        "[FD00::1]:8443",
        "[::ffff:c0a8:114]",
    ]
    refused = [
        "evil.example",
        "192.168.1.20.evil.example",
        "2130706433",
        "0x7f.1",
        "127.1",
        "0177.0.0.1",
        "192.168.1.020",
        "192.168.1.256",
        "192.168.1.20..",
        "fd00::1",
        "[fd00::1",
        "[fe80::1%25eth0]",
        "[192.168.1.20]",
        "[*]",
        "",
    ]
    with serve(app, mode=mode) as srv:
        port = srv.server.addresses[0].port
        assert {host: ask(port, host) for host in allowed} == dict.fromkeys(allowed, 200)
        assert {host: ask(port, host) for host in refused} == dict.fromkeys(refused, 421)
    assert len(calls) == len(allowed)


def test_ip_addresses_with_names_below_one(serve) -> None:
    app = make_app(True, [], allowed_hosts=[ADDRESSES, "*.dev.example"])
    with serve(app) as srv:
        port = srv.server.addresses[0].port
        assert [ask(port, host) for host in ("a.dev.example", "10.0.0.1", "app.example")] == [200, 200, 421]


@pytest.mark.parametrize("version", [HTTPVersion.HTTP_1_1, HTTPVersion.HTTP_2, HTTPVersion.HTTP_3])
def test_ip_addresses_in_every_version(serve, pki, version) -> None:
    h3 = version is HTTPVersion.HTTP_3
    config = ClientConfig(trust_env=False, tls=pki.client_tls(), http3=h3, http_version=version)
    app = make_app(True, [], allowed_hosts=[ADDRESSES])
    with serve(app, tls=pki.server_tls(), http3=h3) as srv, SyncClient(config=config) as c:
        codes = [c.get(srv.url(host=host)).status_code for host in ("127.0.0.1", "localhost")]
    assert codes == [200, 421]


def test_ip_addresses_that_are_only_reported(serve) -> None:
    events: list[SecurityEvent] = []
    config = ServerConfig(allowed_hosts=["app.example", ADDRESSES], report_only=[SecurityPolicy.ALLOWED_HOSTS])
    app = Application(config=config, on_security_event=events.append)
    with serve(app) as srv:
        port = srv.server.addresses[0].port
        assert ask(port, "192.0.2.1") == 404 and not events
        assert ask(port, "evil.example") == 404 and len(events) == 1


def test_a_group_is_kept_as_its_member() -> None:
    config = ServerConfig(allowed_hosts=["App.Example.", ADDRESSES, "app.example", "::1", ADDRESSES])
    assert config.allowed_hosts == ("app.example", ADDRESSES, "[::1]")
    with pytest.raises(ValueError, match="allowed_hosts"):  # what the core calls all IP addresses
        ServerConfig(allowed_hosts=["[*]"])
    with pytest.raises(TypeError, match="allowed_hosts"):
        ServerConfig(allowed_hosts=ADDRESSES)  # type: ignore[arg-type]
