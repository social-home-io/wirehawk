"""``request.cgi_variables()``: a request as the variables of CGI/1.1, which gateways such as WSGI start from."""

from __future__ import annotations

import socket
import tempfile
from collections.abc import Callable
from typing import Any

import pytest
from wirehawk.client import ClientConfig, HTTPVersion, SyncClient
from wirehawk.testing import make_mocked_async_request, make_mocked_sync_request
from wirehawk.web import (
    Application,
    AsyncRequest,
    ExecutionMode,
    ListenConfig,
    Request,
    Response,
    ServerConfig,
    SyncRequest,
    SyncServer,
    UnixListenConfig,
)

Variables = dict[str, str]
FORMS = ["sync", "async", "threaded"]


def recording(seen: list[Variables], form: str, script_name: str = "", change: Callable[[Request], None] | None = None):
    def note(request: Request) -> Response:
        if change is not None:
            change(request)
        seen.append(request.cgi_variables(script_name))
        return Response()

    def sync_handler(request: SyncRequest) -> Response:
        return note(request)

    async def async_handler(request: AsyncRequest) -> Response:
        return note(request)

    app = Application()
    app.add_route("*", "/{path:.*}", async_handler if form == "async" else sync_handler)
    return app


def mode(form: str) -> dict[str, Any]:
    return {"mode": ExecutionMode.THREADED} if form == "threaded" else {}


def send(srv: Any, lines: list[bytes], body: bytes = b"") -> bytes:
    with socket.create_connection(("127.0.0.1", srv.server.addresses[0].port), timeout=5) as sock:
        sock.sendall(b"\r\n".join([*lines, b"Connection: close"]) + b"\r\n\r\n" + body)
        answer = b""
        while chunk := sock.recv(65536):
            answer += chunk
    return answer


def asked(serve: Any, *lines: bytes, form: str = "sync", script_name: str = "", change: Any = None, **config: Any):
    """The variables of one HTTP/1 request with these lines."""
    seen: list[Variables] = []
    with serve(recording(seen, form, script_name, change), **mode(form), **config) as srv:
        answer = send(srv, list(lines))
    assert answer.startswith(b"HTTP/1.1 200"), answer
    return seen[0]


@pytest.mark.parametrize("form", FORMS)
def test_a_request(serve: Any, form: str) -> None:
    variables = asked(
        serve,
        b"GET /shop/caf%C3%A9?q=%20x&y HTTP/1.1",
        b"Host: example.org:8080",
        b"User-Agent: test",
        b"Accept: */*",
        b"X-Custom-Name: some \xe9",
        form=form,
        script_name="/shop",
    )
    assert variables.pop("REMOTE_PORT").isdecimal()
    assert variables == {
        "GATEWAY_INTERFACE": "CGI/1.1",
        "SERVER_SOFTWARE": "wirehawk",
        "REQUEST_METHOD": "GET",
        "SCRIPT_NAME": "/shop",
        "PATH_INFO": "/caf\xc3\xa9",  # the bytes of the path as Latin-1
        "QUERY_STRING": "q=%20x&y",
        "REQUEST_URI": "/shop/caf%C3%A9?q=%20x&y",
        "SERVER_PROTOCOL": "HTTP/1.1",
        "SERVER_NAME": "example.org",
        "SERVER_PORT": "8080",
        "REMOTE_ADDR": "127.0.0.1",
        "HTTP_HOST": "example.org:8080",
        "HTTP_USER_AGENT": "test",
        "HTTP_ACCEPT": "*/*",
        "HTTP_X_CUSTOM_NAME": "some \xe9",
        "HTTP_CONNECTION": "close",
    }


@pytest.mark.parametrize(
    ("target", "info"),
    [
        (b"/", "/"),
        (b"/a%2Fb", "/a/b"),
        (b"/%FF%00", "/\xff\x00"),
        (b"/100%", "/100%"),
        (b"/%zz%4", "/%zz%4"),
        (b"/a+b", "/a+b"),
        (b"/a%3Fb?c", "/a?b"),
    ],
)
def test_the_path_is_decoded_to_its_bytes(serve: Any, target: bytes, info: str) -> None:
    variables = asked(serve, b"GET " + target + b" HTTP/1.1", b"Host: x")
    assert variables["PATH_INFO"] == info
    assert variables["REQUEST_URI"] == target.decode()


@pytest.mark.parametrize(
    ("host", "name", "port"),
    [
        (b"example.org", "example.org", "80"),
        (b"example.org:81", "example.org", "81"),
        (b"[::1]", "[::1]", "80"),
        (b"[::1]:81", "[::1]", "81"),
    ],
)
def test_the_server_is_what_the_client_asked_for(serve: Any, host: bytes, name: str, port: str) -> None:
    variables = asked(serve, b"GET / HTTP/1.1", b"Host: " + host)
    assert (variables["SERVER_NAME"], variables["SERVER_PORT"]) == (name, port)


def test_without_a_host_it_is_where_the_connection_arrived(serve: Any) -> None:
    seen: list[Variables] = []
    with serve(recording(seen, "sync")) as srv:
        send(srv, [b"GET / HTTP/1.0"])
        port = srv.server.addresses[0].port
    assert (seen[0]["SERVER_NAME"], seen[0]["SERVER_PORT"]) == ("127.0.0.1", str(port))
    assert seen[0]["SERVER_PROTOCOL"] == "HTTP/1.0"
    assert "HTTP_HOST" not in seen[0]


def test_repeated_headers_are_joined(serve: Any) -> None:
    variables = asked(
        serve, b"GET / HTTP/1.1", b"Host: x", b"X-A: 1", b"x-a: 2", b"X-A: 3", b"Cookie: a=1", b"Cookie: b=2"
    )
    assert variables["HTTP_X_A"] == "1,2,3"
    assert variables["HTTP_COOKIE"] == "a=1; b=2"


def test_headers_that_could_pass_for_others_are_left_out(serve: Any) -> None:
    """``X_User`` has the variable of ``X-User``, which a proxy may set; ``HTTP_PROXY`` configures HTTP clients."""
    variables = asked(
        serve,
        b"GET / HTTP/1.1",
        b"Host: x",
        b"X_User: admin",
        b"Content_Length: 5",
        b"Content_Type: text/evil",
        b"pRoXy: http://evil",
    )
    assert not {"HTTP_X_USER", "HTTP_PROXY", "CONTENT_LENGTH", "CONTENT_TYPE", "HTTP_CONTENT_LENGTH"} & set(variables)


def test_the_body_has_no_prefix_in_its_variables(serve: Any) -> None:
    seen: list[Variables] = []
    with serve(recording(seen, "sync")) as srv:
        send(srv, [b"POST / HTTP/1.1", b"Host: x", b"Content-Type: text/x", b"Content-Length: 2"], b"hi")
        send(srv, [b"POST / HTTP/1.1", b"Host: x", b"Transfer-Encoding: chunked"], b"2\r\nhi\r\n0\r\n\r\n")
    known, chunked = seen
    assert (known["CONTENT_TYPE"], known["CONTENT_LENGTH"]) == ("text/x", "2")
    assert not {"HTTP_CONTENT_TYPE", "HTTP_CONTENT_LENGTH"} & set(known)
    assert not {"CONTENT_LENGTH", "HTTP_TRANSFER_ENCODING"} & set(chunked)


@pytest.mark.parametrize("version", ["h2", "h3"])
def test_the_authority_stands_for_the_host(serve: Any, pki: Any, version: str) -> None:
    seen: list[Variables] = []
    config = ClientConfig(
        trust_env=False,
        tls=pki.client_tls(),
        http3=version == "h3",
        http_version=HTTPVersion.HTTP_3 if version == "h3" else HTTPVersion.HTTP_2,
    )
    with (
        serve(recording(seen, "sync"), tls=pki.server_tls(), http3=version == "h3") as srv,
        SyncClient(config=config) as c,
    ):
        url = srv.url(host="localhost")
        assert c.get(url + "/x").status_code == 200
    assert seen[0]["HTTP_HOST"] == url.removeprefix("https://")
    assert seen[0]["SERVER_PROTOCOL"] == f"HTTP/{version[1]}"
    assert (seen[0]["SERVER_NAME"], seen[0]["SERVER_PORT"]) == ("localhost", url.rpartition(":")[2])


def test_the_client_behind_a_trusted_proxy(serve: Any) -> None:
    lines = (b"GET / HTTP/1.1", b"Host: x", b"X-Forwarded-For: 192.0.2.7", b"X-Forwarded-Proto: https")
    trusting = asked(serve, *lines, trusted_proxies=["127.0.0.1"], forwarded_origin=True)
    assert trusting["REMOTE_ADDR"] == "192.0.2.7"
    assert "REMOTE_PORT" not in trusting  # only the proxy knows it
    assert trusting["SERVER_PORT"] == "443"
    plain = asked(serve, *lines)
    assert plain["REMOTE_ADDR"] == "127.0.0.1"
    assert plain["SERVER_PORT"] == "80"
    assert plain["HTTP_X_FORWARDED_FOR"] == "192.0.2.7"


def test_what_a_middleware_changed_is_changed_here(serve: Any) -> None:
    """One that takes a header off protects the application from it."""

    def change(request: Request) -> None:
        del request.headers["X-User"]
        request.headers["X-New"] = "1"

    variables = asked(serve, b"GET / HTTP/1.1", b"Host: x", b"X-User: admin", change=change)
    assert "HTTP_X_USER" not in variables
    assert variables["HTTP_X_NEW"] == "1"
    assert variables["HTTP_HOST"] == "x"


def test_a_unix_domain_socket_has_no_addresses() -> None:
    seen: list[Variables] = []
    server = SyncServer(recording(seen, "sync"), ServerConfig(listen=[ListenConfig(port=0)]))
    server.start()
    try:
        # Not in tmp_path: the path of a socket has to be short.
        with tempfile.TemporaryDirectory() as folder, socket.socket(socket.AF_UNIX) as sock:
            path = f"{folder}/s"
            server.start_unix_listener(UnixListenConfig(path=path))
            sock.settimeout(5)
            sock.connect(path)
            sock.sendall(b"GET / HTTP/1.0\r\n\r\n")
            assert sock.recv(65536).startswith(b"HTTP/1.")
    finally:
        server.stop()
    assert not {"REMOTE_ADDR", "REMOTE_PORT"} & set(seen[0])
    assert (seen[0]["SERVER_NAME"], seen[0]["SERVER_PORT"]) == ("localhost", "80")


@pytest.mark.parametrize("script_name", ["/shop", "/a%20b", "shop", "/"])
def test_a_script_name_that_is_no_part_of_the_path(script_name: str) -> None:
    request = make_mocked_sync_request("GET", "/other")
    with pytest.raises(ValueError, match="script_name"):
        request.cgi_variables(script_name)


@pytest.mark.parametrize("make", [make_mocked_async_request, make_mocked_sync_request])
def test_mocked_requests_have_them(make: Any) -> None:
    variables = make("GET", "/a/b?c", headers={"Host": "x", "X-A": "1"}).cgi_variables("/a")
    assert (variables["PATH_INFO"], variables["QUERY_STRING"], variables["HTTP_X_A"]) == ("/b", "c", "1")
