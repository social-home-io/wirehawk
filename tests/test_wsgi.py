"""``wirehawk.wsgi``: WSGI applications (PEP 3333) as routes.

Most tests run in both execution modes, and both ways a request can take: straight from the core, and as a
``def`` handler of an application that has more (here a middleware). They must not differ.
"""

from __future__ import annotations

import ast
import io
import logging
import socket
import sys
import threading
import time
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path
from typing import Any
from wsgiref.validate import validator

import pytest
import wirehawk.wsgi
from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion, SyncClient
from wirehawk.web import (
    AccessLogConfig,
    Application,
    AsyncServer,
    BodyDelivery,
    ClientDisconnect,
    ExecutionConfig,
    ExecutionMode,
    HardenedServerConfig,
    ListenConfig,
    Response,
    ServerConfig,
    ServerLimits,
    ServerTimeouts,
    UnixListenConfig,
)
from wirehawk.wsgi import WSGIConfig, mount_wsgi

WAIT = 5.0
TEXT = [("Content-Type", "text/plain")]
Environ = dict[str, Any]


class Way:
    """How requests reach the application."""

    def __init__(self, mode: ExecutionMode, direct: bool) -> None:
        self.mode = mode
        self.direct = direct

    def app(self, wsgi_app: Any, path: str = "/", **options: Any) -> Application:
        app = Application(middlewares=[] if self.direct else [self.middleware()])
        mount_wsgi(app, wsgi_app, path, **options)
        return app

    def middleware(self) -> Any:
        if self.mode is ExecutionMode.THREADED:
            return lambda request, handler: handler(request)

        async def passing(request: Any, handler: Any) -> Any:
            return await handler(request)

        return passing


@pytest.fixture(
    params=[(m, d) for m in (ExecutionMode.AUTO, ExecutionMode.THREADED) for d in (True, False)],
    ids=["auto-direct", "auto-handler", "threaded-direct", "threaded-handler"],
)
def way(request: pytest.FixtureRequest) -> Way:
    return Way(*request.param)


@pytest.fixture
def run(serve: Any, way: Way) -> Callable[..., Any]:
    def start(wsgi_app: Any, path: str = "/", options: Any = None, **config: Any) -> Any:
        config.setdefault("access_log", AccessLogConfig(enabled=False))
        return serve(way.app(wsgi_app, path, **(options or {})), mode=way.mode, **config)

    return start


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


def get(path: bytes = b"/", *headers: bytes, method: bytes = b"GET", body: bytes = b"") -> bytes:
    lines = [method + b" " + path + b" HTTP/1.1", b"Host: example", b"Connection: close", *headers]
    if body:
        lines.append(b"Content-Length: %d" % len(body))
    return b"\r\n".join(lines) + b"\r\n\r\n" + body


def split(answer: bytes) -> tuple[bytes, dict[str, str], bytes]:
    head, _, body = answer.partition(b"\r\n\r\n")
    status, *lines = head.split(b"\r\n")
    fields = [line.decode("latin-1").partition(": ") for line in lines]
    return status, {name.lower(): value for name, _, value in fields}, body


def errors_logged(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [r.getMessage() for r in caplog.records if r.levelno >= logging.ERROR]


def eventually(what: Callable[[], object]) -> bool:
    deadline = time.monotonic() + WAIT
    while not what():
        if time.monotonic() > deadline:
            return False
        time.sleep(0.01)
    return True


class Body:
    """What frameworks return: an iterable with a ``close()``."""

    def __init__(self, *chunks: bytes, then: Callable[[], object] | None = None) -> None:
        self.chunks: Iterable[bytes] = chunks
        self.then = then
        self.closed = 0
        self.exhausted = False

    def __iter__(self) -> Iterator[bytes]:
        yield from self.chunks
        self.exhausted = True

    def close(self) -> None:
        self.closed += 1
        if self.then is not None:
            self.then()


def answering(
    result: Any, status: str = "200 OK", headers: list[tuple[str, str]] = TEXT, seen: list[Environ] | None = None
) -> Any:
    def app(environ: Environ, start_response: Any) -> Any:
        if seen is not None:
            seen.append(environ)
        start_response(status, list(headers))
        return result

    return app


def length(n: int) -> list[tuple[str, str]]:
    return [*TEXT, ("Content-Length", str(n))]


# ------------------------------------------------------------ the environ
def test_the_environ(run: Any) -> None:
    seen: list[Environ] = []
    with run(answering([b"fine"], seen=seen)) as srv:
        answer = split(exchange(srv, get(b"/caf%C3%A9?q=1", b"X-A: \xe9", b"X_B: 1", b"Proxy: evil")))
        port = str(srv.server.addresses[0].port)
    assert answer[0] == b"HTTP/1.1 200 OK"
    assert answer[1]["content-type"] == "text/plain"
    assert answer[1]["content-length"] == "4"
    assert answer[2] == b"fine"
    environ = seen[0]
    assert type(environ) is dict
    assert environ["REQUEST_METHOD"] == "GET"
    assert (environ["SCRIPT_NAME"], environ["PATH_INFO"]) == ("", "/caf\xc3\xa9")
    assert environ["QUERY_STRING"] == "q=1"
    assert environ["SERVER_PROTOCOL"] == "HTTP/1.1"
    assert (environ["SERVER_NAME"], environ["SERVER_PORT"]) == ("example", "80")
    assert port != "80"
    assert environ["REMOTE_ADDR"] == "127.0.0.1"
    assert environ["HTTP_X_A"] == "\xe9"
    assert "HTTP_X_B" not in environ
    assert "HTTP_PROXY" not in environ
    assert "CONTENT_LENGTH" not in environ
    assert environ["wsgi.version"] == (1, 0)
    assert environ["wsgi.url_scheme"] == "http"
    assert environ["wsgi.errors"] is sys.stderr
    assert environ["wsgi.multithread"] is True
    assert environ["wsgi.multiprocess"] is False
    assert environ["wsgi.run_once"] is False
    assert environ["wsgi.input_terminated"] is True
    assert environ["wsgi.input"].read() == b""


def test_each_request_has_an_environ_of_its_own(run: Any) -> None:
    """Applications write into it, and into the lists of a former one."""
    found: list[bool] = []

    def app(environ: Environ, start_response: Any) -> list[bytes]:
        found.append("mine" in environ)
        environ["mine"] = 1
        start_response("200 OK", TEXT)
        return [b""]

    with run(app) as srv:
        for _ in range(3):
            exchange(srv, get())
    assert found == [False] * 3


@pytest.mark.parametrize("version", ["h1", "h2", "h3"])
def test_every_version_of_http(serve: Any, pki: Any, way: Way, version: str) -> None:
    seen: list[Environ] = []
    versions = {"h1": HTTPVersion.HTTP_1_1, "h2": HTTPVersion.HTTP_2, "h3": HTTPVersion.HTTP_3}
    config = ClientConfig(trust_env=False, tls=pki.client_tls(), http3=version == "h3", http_version=versions[version])
    app = way.app(answering(Body(b"a", b"b"), seen=seen))
    log = AccessLogConfig(enabled=False)
    with (
        serve(app, tls=pki.server_tls(), http3=version == "h3", mode=way.mode, access_log=log) as srv,
        SyncClient(config=config) as c,
    ):
        response = c.post(srv.url(host="localhost") + "/x", content=b"body")
        assert (response.status_code, response.content) == (200, b"ab")
    assert seen[0]["wsgi.url_scheme"] == "https"
    assert seen[0]["HTTP_HOST"].startswith("localhost:")
    assert seen[0]["SERVER_PROTOCOL"] == {"h1": "HTTP/1.1", "h2": "HTTP/2", "h3": "HTTP/3"}[version]


@pytest.mark.parametrize(
    ("target", "script_name", "info"),
    [
        (b"/shop", "/shop", ""),
        (b"/shop/", "/shop", "/"),
        (b"/shop/a%2Fb", "/shop", "/a/b"),
        (b"/sh%6Fp/x", "/shop", "/x"),
    ],
)
def test_a_mount_has_its_path_in_script_name(run: Any, target: bytes, script_name: str, info: str) -> None:
    seen: list[Environ] = []
    with run(answering([b""], seen=seen), "/shop") as srv:
        assert exchange(srv, get(target)).startswith(b"HTTP/1.1 200")
        assert exchange(srv, get(b"/shopping")).startswith(b"HTTP/1.1 404")
    assert [(e["SCRIPT_NAME"], e["PATH_INFO"]) for e in seen] == [(script_name, info)]


def test_the_prefix_that_a_proxy_takes_off(run: Any) -> None:
    seen: list[Environ] = []
    with run(answering([b""], seen=seen), "/api", {"config": WSGIConfig(script_name="/shop/")}) as srv:
        exchange(srv, get(b"/api/x"))
    assert (seen[0]["SCRIPT_NAME"], seen[0]["PATH_INFO"]) == ("/shop/api", "/x")


def test_behind_a_trusted_proxy(run: Any) -> None:
    seen: list[Environ] = []
    lines = (b"X-Forwarded-For: 192.0.2.7", b"X-Forwarded-Proto: https", b"X-Forwarded-Host: shop.example")
    with run(answering([b""], seen=seen)) as srv:
        exchange(srv, get(b"/", *lines))
    with run(answering([b""], seen=seen), trusted_proxies=["127.0.0.1"], forwarded_origin=True) as srv:
        exchange(srv, get(b"/", *lines))
    assert [(e["REMOTE_ADDR"], e["wsgi.url_scheme"]) for e in seen] == [("127.0.0.1", "http"), ("192.0.2.7", "https")]
    assert [e["HTTP_HOST"] for e in seen] == ["example", "example"]  # not that of X-Forwarded-Host


# ------------------------------------------------------------ the request's body
def echo(environ: Environ, start_response: Any) -> list[bytes]:
    data = environ["wsgi.input"].read()
    start_response("200 OK", [("X-Length", environ.get("CONTENT_LENGTH", "none"))])
    return [data]


@pytest.mark.parametrize("size", [1, 5000, 300_000])
def test_a_body(run: Any, size: int) -> None:
    body = bytes(range(256)) * (size // 256 + 1)
    with run(echo) as srv:
        _, headers, answer = split(exchange(srv, get(method=b"POST", body=body)))
    assert answer == body
    assert headers["x-length"] == str(len(body))


def test_a_chunked_body(run: Any) -> None:
    request = get(b"/", b"Transfer-Encoding: chunked", method=b"POST") + b"3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n"
    with run(echo) as srv:
        assert split(exchange(srv, request))[2] == b"abcde"


def test_a_chunked_body_has_a_length_once_it_is_complete(run: Any) -> None:
    """Django and others take a request without CONTENT_LENGTH for one without a body."""
    request = get(b"/", b"Transfer-Encoding: chunked", method=b"POST") + b"3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n"
    with run(echo, options={"body": BodyDelivery.COMPLETE, "max_body_size": 1000}) as srv:
        _, headers, answer = split(exchange(srv, request))
    assert (headers["x-length"], answer) == ("5", b"abcde")


@pytest.mark.parametrize("size", [50, 300_000])
def test_the_input_is_a_file(run: Any, size: int) -> None:
    lines = [b"%05d\n" % i for i in range(size // 6)]
    found: list[Any] = []

    def app(environ: Environ, start_response: Any) -> list[bytes]:
        body = environ["wsgi.input"]
        found.extend([body.readline(), body.read(3), body.readline(1), body.readline(), body.readlines(12)])
        found.append(list(body))
        found.extend([body.read(), body.read(5), body.readline()])
        start_response("200 OK", TEXT)
        return [b""]

    with run(app) as srv:
        assert exchange(srv, get(method=b"POST", body=b"".join(lines))).startswith(b"HTTP/1.1 200")
    assert found[:4] == [lines[0], lines[1][:3], lines[1][3:4], lines[1][4:]]
    assert b"".join(found[4] + found[5]) == b"".join(lines[2:])
    assert found[6:] == [b"", b"", b""]


@pytest.mark.parametrize("declared", [True, False])
def test_a_body_above_the_limit_is_a_413(run: Any, declared: bool, caplog: pytest.LogCaptureFixture) -> None:
    """Also if the application takes the error for its own affair."""
    called: list[int] = []

    def app(environ: Environ, start_response: Any) -> list[bytes]:
        called.append(1)
        try:
            environ["wsgi.input"].read()
        except OSError:
            start_response("200 OK", TEXT)
            return [b"all is well"]
        raise AssertionError("it was read")

    request = (
        get(method=b"POST", body=b"x" * 2000)
        if declared
        else get(b"/", b"Transfer-Encoding: chunked", method=b"POST") + b"7d0\r\n" + b"x" * 2000 + b"\r\n0\r\n\r\n"
    )
    with run(app, options={"max_body_size": 1000}) as srv:
        assert exchange(srv, request).startswith(b"HTTP/1.1 413")
    assert bool(called) is not declared
    assert not errors_logged(caplog)


def test_an_application_that_fails_over_a_body_that_is_too_large(run: Any, caplog: pytest.LogCaptureFixture) -> None:
    def app(environ: Environ, start_response: Any) -> list[bytes]:
        try:
            environ["wsgi.input"].read()
        except OSError as exc:
            raise KeyError("no form") from exc
        raise AssertionError("it was read")

    request = get(b"/", b"Transfer-Encoding: chunked", method=b"POST") + b"7d0\r\n" + b"x" * 2000 + b"\r\n0\r\n\r\n"
    with run(app, options={"max_body_size": 1000}) as srv:
        assert exchange(srv, request).startswith(b"HTTP/1.1 413")
    assert not errors_logged(caplog)


def test_a_body_that_does_not_come_is_a_408(run: Any) -> None:
    request = get(b"/", b"Content-Length: 300000", method=b"POST") + b"x"
    with run(echo, timeouts=ServerTimeouts(body_read=0.2)) as srv:
        assert exchange(srv, request).startswith(b"HTTP/1.1 408")


def test_a_small_body_that_does_not_come_closes_the_connection(run: Any) -> None:
    called: list[Environ] = []
    with run(answering([b""], seen=called), timeouts=ServerTimeouts(body_read=0.2)) as srv:
        assert exchange(srv, get(b"/", b"Content-Length: 100", method=b"POST") + b"x") == b""
    assert not called


def test_one_thread_is_told_to_the_application(serve: Any, way: Way) -> None:
    for threads in (1, 2):
        seen: list[Environ] = []
        quiet = AccessLogConfig(enabled=False)
        with serve(
            way.app(answering([b""], seen=seen)), mode=way.mode, handler_threads=threads, access_log=quiet
        ) as srv:
            exchange(srv, get())
        assert seen[0]["wsgi.multithread"] is (threads > 1)


def test_a_client_that_leaves_while_it_sends(run: Any, caplog: pytest.LogCaptureFixture) -> None:
    errors: list[BaseException] = []
    over = threading.Event()

    def app(environ: Environ, start_response: Any) -> list[bytes]:
        try:
            environ["wsgi.input"].read()
        except BaseException as exc:
            errors.append(exc)
            raise
        finally:
            over.set()
        return []

    with run(app) as srv:
        with connect(srv) as sock:
            sock.sendall(get(b"/", b"Content-Length: 300000", method=b"POST") + b"x")
            time.sleep(0.1)
        assert over.wait(WAIT)
    assert isinstance(errors[0], OSError)
    assert not errors_logged(caplog)


# ------------------------------------------------------------ the response
@pytest.mark.parametrize(
    "result", [[b"ab", b"cd"], (b"abcd",), [b"abcd"], Body(b"abcd"), Body(b"", b"ab", b"", b"cd"), {b"abcd": 1}]
)
def test_what_an_application_returns(serve: Any, way: Way, result: Any) -> None:
    config = {"mode": way.mode, "access_log": AccessLogConfig(enabled=False)}
    with serve(way.app(answering(result)), **config) as srv:
        status, headers, body = split(exchange(srv, get()))
    assert status == b"HTTP/1.1 200 OK"
    if "transfer-encoding" in headers:
        assert body.endswith(b"0\r\n\r\n")
        body = b"".join(body.split(b"\r\n")[1:-3:2])
    else:
        assert headers["content-length"] == "4"
    assert body == b"abcd"


@pytest.mark.parametrize("result", [[], [b""], (), Body(), Body(b""), Body(b"", b"")])
def test_an_empty_response(serve: Any, way: Way, result: Any) -> None:
    config = {"mode": way.mode, "access_log": AccessLogConfig(enabled=False)}
    with serve(way.app(answering(result)), **config) as srv:
        status, headers, body = split(exchange(srv, get()))
    assert (status, headers["content-length"], body) == (b"HTTP/1.1 200 OK", "0", b"")


def test_a_reason_and_headers_of_its_own(run: Any) -> None:
    headers = [("X-A", "caf\xe9"), ("Set-Cookie", "a=1"), ("Set-Cookie", "b=2")]
    with run(answering([b""], "299 Tr\xe8s bien", headers)) as srv:
        answer = exchange(srv, get())
    assert answer.startswith(b"HTTP/1.1 299 Tr\xe8s bien\r\n")
    assert b"X-A: caf\xe9\r\n" in answer
    assert answer.count(b"Set-Cookie: ") == 2


@pytest.mark.parametrize("line", ["200", "200 ", "200 OK"])
def test_the_usual_reason(run: Any, line: str) -> None:
    with run(answering([b""], line)) as srv:
        assert exchange(srv, get()).startswith(b"HTTP/1.1 200 OK\r\n")


@pytest.mark.parametrize(
    ("status", "headers"),
    [
        ("OK", []),
        ("20", []),
        ("2000 OK", []),
        ("101 Switching Protocols", []),
        ("\u0662\u0660\u0660 OK", []),
        ("200 a\r\nX-Evil: 1", []),
        ("200 OK", [("X-A", "1\r\nX-Evil: 1")]),
        ("200 OK", [("X A", "1")]),
        ("200 OK", [(":reason", "Evil")]),
        ("200 OK", [(":status", "500")]),
        ("200 OK", [("Content-Length", "-1")]),
        ("200 OK", [("Content-Length", "1, 1")]),
        ("200 OK", [("Content-Length", "")]),
        ("200 OK", [("Content-Length", "1"), ("content-length", "2")]),
        ("200 OK", [("X-A", 5)]),
    ],
)
@pytest.mark.parametrize("result", [[b"x"], Body(b"x", b"y")])
def test_a_head_that_can_not_be_sent_is_a_500(
    run: Any, status: str, headers: Any, result: Any, caplog: pytest.LogCaptureFixture
) -> None:
    with run(answering(result, status, headers)) as srv:
        answer = exchange(srv, get())
    assert answer.startswith(b"HTTP/1.1 500")
    assert b"Evil" not in answer
    assert len(errors_logged(caplog)) == 1


def test_chunks_are_sent_as_they_come(run: Any) -> None:
    """PEP 3333: a server must not hold one back."""
    go_on = threading.Event()

    def app(environ: Environ, start_response: Any) -> Iterator[bytes]:
        start_response("200 OK", TEXT)
        yield b"first"
        assert go_on.wait(WAIT)
        yield b"second"

    with run(app) as srv, connect(srv) as sock:
        sock.sendall(get())
        answer = b""
        while b"first" not in answer:
            answer += sock.recv(65536)
        assert b"second" not in answer
        go_on.set()
        while chunk := sock.recv(65536):
            answer += chunk
    assert b"second" in answer


def test_start_response_with_the_first_chunk(run: Any) -> None:
    def app(environ: Environ, start_response: Any) -> Iterator[bytes]:
        yield b""
        start_response("201 Created", TEXT)
        yield b"late"

    with run(app) as srv:
        answer = exchange(srv, get())
    assert answer.startswith(b"HTTP/1.1 201 Created")
    assert b"late" in answer


def test_write(run: Any) -> None:
    def app(environ: Environ, start_response: Any) -> Any:
        write = start_response("200 OK", length(6))
        write(b"ab")
        write(b"")
        write(b"cd")
        return Body(b"ef")

    with run(app) as srv:
        _, headers, body = split(exchange(srv, get()))
    assert (headers["content-length"], body) == ("6", b"abcdef")


def test_a_generator_that_writes(run: Any) -> None:
    def app(environ: Environ, start_response: Any) -> Iterator[bytes]:
        write = start_response("200 OK", length(4))
        write(b"ab")
        yield b""
        yield b"cd"

    with run(app) as srv:
        assert split(exchange(srv, get()))[2] == b"abcd"


def test_write_and_a_list_above_the_length(run: Any, caplog: pytest.LogCaptureFixture) -> None:
    def app(environ: Environ, start_response: Any) -> list[bytes]:
        start_response("200 OK", length(3))(b"ab")
        return [b"c", b"d"]

    with run(app) as srv:
        assert split(exchange(srv, get()))[2] == b"abc"
    assert not errors_logged(caplog)  # "d" wasn't asked for


def test_write_after_the_request(run: Any, caplog: pytest.LogCaptureFixture) -> None:
    kept: list[Any] = []

    def app(environ: Environ, start_response: Any) -> list[bytes]:
        kept.append(start_response("200 OK", TEXT))
        return [b"fine"]

    with run(app) as srv:
        assert split(exchange(srv, get()))[2] == b"fine"
        assert eventually(lambda: kept)
        time.sleep(0.05)
        with pytest.raises(RuntimeError):
            kept[0](b"more")


def test_no_start_response(run: Any, caplog: pytest.LogCaptureFixture) -> None:
    for result in ([b"x"], Body(b"x"), Body(), []):
        caplog.clear()
        with run(lambda environ, start_response, result=result: result) as srv:
            assert exchange(srv, get()).startswith(b"HTTP/1.1 500")
        assert len(errors_logged(caplog)) == 1


@pytest.mark.parametrize(
    "result",
    ["text", ["text"], [1], Body("text"), b"bytes", None, 5, [None, b"x"], Body(None, b"x"), Body("", b"x"), Body(0)],
)
def test_what_is_no_response(run: Any, result: Any, caplog: pytest.LogCaptureFixture) -> None:
    with run(answering(result)) as srv:
        assert exchange(srv, get()).startswith(b"HTTP/1.1 500")
    assert len(errors_logged(caplog)) == 1


def test_start_response_twice(run: Any) -> None:
    def app(environ: Environ, start_response: Any) -> list[bytes]:
        start_response("200 OK", TEXT)
        start_response("200 OK", TEXT)
        return [b""]

    with run(app) as srv:
        assert exchange(srv, get()).startswith(b"HTTP/1.1 500")


def test_start_response_again_after_one_that_failed(run: Any) -> None:
    """Also then it takes an ``exc_info``."""

    def app(environ: Environ, start_response: Any) -> list[bytes]:
        try:
            start_response("oops", [])
        except ValueError:
            start_response("200 OK", TEXT, sys.exc_info() if environ["PATH_INFO"] == "/right" else None)
        return [b"fine"]

    with run(app) as srv:
        assert exchange(srv, get(b"/wrong")).startswith(b"HTTP/1.1 500")
        assert exchange(srv, get(b"/right")).startswith(b"HTTP/1.1 200")


def test_exc_info_replaces_a_head_that_is_not_sent(run: Any) -> None:
    def app(environ: Environ, start_response: Any) -> list[bytes]:
        start_response("200 OK", length(3))
        try:
            raise KeyError("x")
        except KeyError:
            start_response("503 Busy", TEXT, sys.exc_info())
        return [b"later"]

    with run(app) as srv:
        status, _, body = split(exchange(srv, get()))
    assert (status, body) == (b"HTTP/1.1 503 Busy", b"later")


def test_exc_info_after_the_head_is_raised(run: Any, caplog: pytest.LogCaptureFixture) -> None:
    raised: list[BaseException] = []

    def app(environ: Environ, start_response: Any) -> Iterator[bytes]:
        start_response("200 OK", TEXT)
        yield b"first"
        try:
            raise KeyError("x")
        except KeyError:
            try:
                start_response("500 Error", TEXT, sys.exc_info())
            except KeyError as exc:
                raised.append(exc)
                raise

    with run(app) as srv:
        answer = exchange(srv, get())
    assert raised
    assert b"first" in answer
    assert not answer.endswith(b"0\r\n\r\n")  # the client sees that it isn't complete
    assert len(errors_logged(caplog)) == 1


# ------------------------------------------------------------ Content-Length
def test_a_length_that_is_too_short_for_the_body(run: Any, caplog: pytest.LogCaptureFixture) -> None:
    for result in ([b"abcdef"], [b"ab", b"cdef"], Body(b"abcdef"), Body(b"ab", b"cdef")):
        caplog.clear()
        with run(answering(result, headers=length(4))) as srv:
            _, headers, body = split(exchange(srv, get()))
        assert (headers["content-length"], body) == ("4", b"abcd")
        assert len(errors_logged(caplog)) == 1
        assert "Content-Length" in errors_logged(caplog)[0]


@pytest.mark.parametrize("result", [[b"ab"], [], Body(), Body(b"")])
def test_a_length_that_is_too_long_is_a_500(run: Any, result: Any, caplog: pytest.LogCaptureFixture) -> None:
    with run(answering(result, headers=length(4))) as srv:
        assert exchange(srv, get()).startswith(b"HTTP/1.1 500")
    assert len(errors_logged(caplog)) == 1


def test_a_length_that_is_too_long_once_the_head_is_sent(run: Any, caplog: pytest.LogCaptureFixture) -> None:
    with run(answering(Body(b"ab"), headers=length(4))) as srv:
        _, headers, body = split(exchange(srv, get(b"/", b"Connection: close")))
    assert (headers["content-length"], body) == ("4", b"ab")  # and the connection is closed
    assert len(errors_logged(caplog)) == 1


@pytest.mark.parametrize(
    "result", [[b"abcd"], [b"ab"], [b""], [], Body(b"abcd"), Body(b"ab"), Body(), Body(b"ab", b"cd")]
)
def test_head_keeps_the_length(run: Any, result: Any, caplog: pytest.LogCaptureFixture) -> None:
    with run(answering(result, headers=length(4))) as srv:
        status, headers, body = split(exchange(srv, get(method=b"HEAD")))
    assert (status, headers["content-length"], body) == (b"HTTP/1.1 200 OK", "4", b"")
    assert not errors_logged(caplog)


def test_head_claims_no_length_that_is_not_known(run: Any) -> None:
    for result in ([b""], [], Body()):
        with run(answering(result)) as srv:
            status, headers, body = split(exchange(srv, get(method=b"HEAD")))
        assert (status, body) == (b"HTTP/1.1 200 OK", b"")
        assert "content-length" not in headers


def test_head_ends_a_stream_without_end(run: Any) -> None:
    stream = Body(*[b"x"] * 1000)
    with run(answering(stream)) as srv:
        assert split(exchange(srv, get(method=b"HEAD")))[2] == b""
        assert eventually(lambda: stream.closed)
    assert not stream.exhausted


@pytest.mark.parametrize("status", ["204 No Content", "304 Not Modified"])
def test_responses_without_a_body(run: Any, status: str, caplog: pytest.LogCaptureFixture) -> None:
    for result, headers in (([], []), ([b"x"], []), (Body(), length(5)), (Body(b"a", b"b"), [])):
        with run(answering(result, status, headers)) as srv:
            answer = exchange(srv, get())
        assert answer.startswith(b"HTTP/1.1 " + status[:3].encode())
        assert answer.endswith(b"\r\n\r\n")
        assert b"Transfer-Encoding" not in answer
    assert not errors_logged(caplog)


# ------------------------------------------------------------ close()
@pytest.mark.parametrize("chunks", [(b"abcd",), (b"ab", b"cd"), (), (b"abcdef",)])
def test_close_is_called_once_and_after_the_response(run: Any, chunks: tuple[bytes, ...]) -> None:
    release = threading.Event()
    body = Body(*chunks, then=lambda: release.wait(WAIT))
    with run(answering(body, headers=length(4) if chunks else TEXT)) as srv, connect(srv) as sock:
        sock.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        answer = b""
        while not answer.endswith(b"\r\n\r\n" + b"abcd" * bool(chunks)):  # it doesn't wait for close()
            answer += sock.recv(65536)
        assert not release.is_set()
        release.set()
        assert eventually(lambda: body.closed)
    assert body.closed == 1


def test_an_application_without_a_length_comes_to_its_end(run: Any) -> None:
    body = Body(b"abcd")
    with run(answering(body)) as srv:
        exchange(srv, get())
        assert eventually(lambda: body.closed)
    assert body.exhausted


@pytest.mark.parametrize("method", [b"GET", b"HEAD"])
@pytest.mark.parametrize("chunks", [(b"abcd",), (b"ab", b"cd"), (b"", b"abcd")])
def test_nothing_is_asked_for_after_the_declared_length(run: Any, chunks: tuple[bytes, ...], method: bytes) -> None:
    """What comes next may take its time, and would keep the thread: PEP 3333 says to stop."""
    waited = threading.Event()

    def endless() -> Iterator[bytes]:
        yield from chunks
        waited.set()
        time.sleep(WAIT)

    body = Body()
    body.chunks = endless()
    with run(answering(body, headers=length(4))) as srv:
        assert split(exchange(srv, get(method=method)))[2] == (b"abcd" if method == b"GET" else b"")
        assert eventually(lambda: body.closed)
    assert not waited.is_set()


@pytest.mark.parametrize("status", ["204 No Content", "304 Not Modified"])
def test_no_excess_without_a_body(run: Any, status: str, caplog: pytest.LogCaptureFixture) -> None:
    with run(answering(Body(b"abc", b"def"), status, length(17))) as srv:
        assert split(exchange(srv, get()))[2] == b""
    assert not errors_logged(caplog)


def test_close_is_called_after_an_error(run: Any, caplog: pytest.LogCaptureFixture) -> None:
    def failing(first: bytes) -> Iterator[bytes]:
        yield first
        raise KeyError("x")

    for first in (b"", b"abcd"):
        caplog.clear()
        body = Body()
        body.chunks = failing(first)
        with run(answering(body)) as srv:
            answer = exchange(srv, get())
            assert eventually(lambda body=body: body.closed)
        assert body.closed == 1
        assert answer.startswith(b"HTTP/1.1 200" if first else b"HTTP/1.1 500")
        assert len(errors_logged(caplog)) == 1


def test_an_error_in_close_is_logged(run: Any, caplog: pytest.LogCaptureFixture) -> None:
    def fail() -> None:
        raise KeyError("x")

    for chunks in ((b"abcd",), (b"ab", b"cd")):
        caplog.clear()
        with run(answering(Body(*chunks, then=fail), headers=length(4))) as srv:
            assert split(exchange(srv, get()))[2] == b"abcd"
            assert eventually(lambda: errors_logged(caplog))
        assert ["close()" in line for line in errors_logged(caplog)] == [True]


def test_a_client_that_leaves_ends_the_response(run: Any, caplog: pytest.LogCaptureFixture) -> None:
    body = Body()
    body.chunks = iter(lambda: time.sleep(0.01) or b"x" * 1000, None)
    with run(answering(body)) as srv:
        with connect(srv) as sock:
            sock.sendall(get())
            assert sock.recv(1000)
        assert eventually(lambda: body.closed)
    assert body.closed == 1
    assert not errors_logged(caplog)


# ------------------------------------------------------------ errors and the server's part
def test_an_application_that_fails(run: Any, caplog: pytest.LogCaptureFixture) -> None:
    def app(environ: Environ, start_response: Any) -> list[bytes]:
        raise KeyError("secret")

    with run(app) as srv:
        answer = exchange(srv, get())
    assert answer.startswith(b"HTTP/1.1 500")
    assert b"secret" not in answer
    assert len(errors_logged(caplog)) == 1
    assert any(r.exc_info and isinstance(r.exc_info[1], KeyError) for r in caplog.records)


def test_a_connection_serves_several_requests(run: Any) -> None:
    def app(environ: Environ, start_response: Any) -> Any:
        environ["wsgi.input"].read()
        start_response("200 OK", TEXT)
        return [environ["PATH_INFO"].encode()]

    with run(app) as srv, SyncClient(config=ClientConfig(trust_env=False)) as c:
        for i in range(20):
            assert c.post(f"{srv.url()}/{i}", content=b"x" * i).content == f"/{i}".encode()


def test_file_wrapper(run: Any) -> None:
    data = bytes(range(256)) * 1000
    file = io.BytesIO(data)

    def app(environ: Environ, start_response: Any) -> Any:
        start_response("200 OK", length(len(data)))
        return environ["wsgi.file_wrapper"](file, 8192)

    with run(app) as srv:
        assert split(exchange(srv, get()))[2] == data
        assert eventually(lambda: file.closed)


def test_file_wrapper_without_close() -> None:
    class File:
        def read(self, size: int) -> bytes:
            return b""

    wrapper = wirehawk.wsgi._files.FileWrapper(File())
    assert list(wrapper) == []
    wrapper.close()


def test_it_runs_several_requests_at_a_time(run: Any) -> None:
    barrier = threading.Barrier(4, timeout=WAIT)

    def app(environ: Environ, start_response: Any) -> list[bytes]:
        barrier.wait()
        start_response("200 OK", TEXT)
        return [b"met"]

    with run(app) as srv:
        answers: list[bytes] = []
        threads = [threading.Thread(target=lambda: answers.append(exchange(srv, get()))) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(WAIT)
    assert [split(a)[2] for a in answers] == [b"met"] * 4


def test_what_a_middleware_takes_off_is_gone(serve: Any, way: Way) -> None:
    seen: list[Environ] = []
    app = Application()

    if way.mode is ExecutionMode.THREADED:

        def blocking(request: Any, handler: Any) -> Any:
            del request.headers["X-User"]
            return handler(request)

        app.middlewares.append(blocking)
    else:

        async def awaiting(request: Any, handler: Any) -> Any:
            del request.headers["X-User"]
            return await handler(request)

        app.middlewares.append(awaiting)
    mount_wsgi(app, answering([b""], seen=seen))
    with serve(app, mode=way.mode) as srv:
        exchange(srv, get(b"/", b"X-User: admin"))
    assert "HTTP_X_USER" not in seen[0]


@pytest.mark.parametrize("mode", [ExecutionMode.AUTO, ExecutionMode.THREADED])
@pytest.mark.parametrize("delivery", list(BodyDelivery))
@pytest.mark.parametrize("chunked", [True, False])
def test_a_body_that_a_middleware_has_read(
    serve: Any, mode: ExecutionMode, delivery: BodyDelivery, chunked: bool
) -> None:
    found: list[bytes] = []

    def blocking(request: Any, handler: Any) -> Any:
        found.append(request.read())
        return handler(request)

    async def awaiting(request: Any, handler: Any) -> Any:
        found.append(await request.read())
        return await handler(request)

    app = Application(middlewares=[blocking if mode is ExecutionMode.THREADED else awaiting])
    mount_wsgi(app, echo, body=delivery, max_body_size=1000)
    request = get(method=b"POST", body=b"hello")
    if chunked:
        request = get(b"/", b"Transfer-Encoding: chunked", method=b"POST") + b"5\r\nhello\r\n0\r\n\r\n"
    with serve(app, mode=mode) as srv:
        _, headers, body = split(exchange(srv, request))
    assert found == [b"hello"]
    assert (body, headers["x-length"]) == (b"hello", "5")


@pytest.mark.parametrize("mode", [ExecutionMode.AUTO, ExecutionMode.THREADED])
@pytest.mark.parametrize(
    "setting",
    [
        {"access_log": AccessLogConfig(enabled=True)},
        {"security_headers": None},
        {"client_disconnect": ClientDisconnect.CANCEL},
        {"strict_paths": True},
        {"limits": ServerLimits(max_requests_per_client=5)},
    ],
    ids=lambda s: next(iter(s)),
)
def test_settings_that_look_at_each_request(serve: Any, mode: ExecutionMode, setting: Any, caplog: Any) -> None:
    """They take effect, whichever way a request goes."""
    caplog.set_level(logging.INFO)
    setting = {k: v for k, v in setting.items() if v is not None}
    setting.setdefault("access_log", AccessLogConfig(enabled=False))
    app = Application()
    mount_wsgi(app, answering([b"fine"]))
    with serve(app, mode=mode, **setting) as srv:
        assert split(exchange(srv, get(b"/x")))[2] == b"fine"
        doubled = exchange(srv, get(b"//x"))
    assert doubled.startswith(b"HTTP/1.1 404" if "strict_paths" in setting else b"HTTP/1.1 200")
    if setting["access_log"].enabled:
        assert any("/x" in r.getMessage() for r in caplog.records)


@pytest.mark.parametrize("mode", [ExecutionMode.AUTO, ExecutionMode.THREADED])
def test_checks_of_the_route_come_first(serve: Any, mode: ExecutionMode) -> None:
    called: list[Environ] = []
    app = Application()
    mount_wsgi(app, answering([b"x"], seen=called), "/closed", networks=["192.0.2.0/24"])
    mount_wsgi(app, answering([b"x"], seen=called), "/once", rate_limit=wirehawk.web.RateLimit(1, window=60))
    mount_wsgi(app, answering([b"open"]), "/open")
    with serve(app, mode=mode, access_log=AccessLogConfig(enabled=False)) as srv:
        assert exchange(srv, get(b"/closed/x")).startswith(b"HTTP/1.1 403")
        assert not called
        assert exchange(srv, get(b"/once/")).startswith(b"HTTP/1.1 200")
        assert exchange(srv, get(b"/once/")).startswith(b"HTTP/1.1 429")
        assert exchange(srv, get(b"/open/")).endswith(b"open")


@pytest.mark.parametrize("mode", [ExecutionMode.AUTO, ExecutionMode.THREADED])
def test_response_hooks_change_it(serve: Any, mode: ExecutionMode) -> None:
    def hook(request: Any, response: Any) -> None:
        response.headers["X-Hook"] = "1"

    app = Application()
    app.on_response_prepare.append(hook)
    mount_wsgi(app, answering(Body(b"abcd"), headers=length(4)))
    with serve(app, mode=mode) as srv:
        assert split(exchange(srv, get()))[1]["x-hook"] == "1"


@pytest.mark.parametrize("mode", [ExecutionMode.AUTO, ExecutionMode.THREADED])
def test_it_shares_the_application_with_other_routes(serve: Any, mode: ExecutionMode) -> None:
    app = Application()
    app.add_route("GET", "/native", lambda request: Response(text="native"))
    app.add_route("GET", "/item/{id}", lambda request: Response(text=request.match_info["id"]))
    mount_wsgi(app, answering([b"inner"]), "/inner")
    mount_wsgi(app, answering([b"outer"]))
    app.add_route("GET", "/late/{id}", lambda request: Response(text="never"))
    with serve(app, mode=mode, access_log=AccessLogConfig(enabled=False)) as srv:
        for path, body in {
            b"/native": b"native",
            b"/item/5": b"5",
            b"/inner": b"inner",
            b"/inner/x": b"inner",
            b"/": b"outer",
            b"/late/1": b"outer",
        }.items():
            assert split(exchange(srv, get(path)))[2] == body, path


@pytest.mark.parametrize("slash", [b"%2F", b"%2f"])
def test_an_encoded_slash_does_not_lead_past_another_route(serve: Any, way: Way, slash: bytes) -> None:
    """The application decodes the path: it would serve what belongs to a route before it."""
    seen: list[Environ] = []
    app = Application(middlewares=[] if way.direct else [way.middleware()])
    app.add_route("*", "/own/{path:.*}", lambda request: Response(status=403))
    app.add_route("GET", "/one/page", lambda request: Response(status=403))
    mount_wsgi(app, answering([b"lan"]), "/lan", networks=["192.0.2.0/24"] if not way.direct else None)
    mount_wsgi(app, answering([b"fine"], seen=seen))
    with serve(app, mode=way.mode, access_log=AccessLogConfig(enabled=False)) as srv:
        for path in (b"/own%sx", b"/own%sx%%2Fy", b"/%%6Fwn%sx", b"/one%spage", b"/lan%sx"):
            assert exchange(srv, get(path % slash)).startswith(b"HTTP/1.1 404"), path
        assert not seen
        for path in (b"/a%sb", b"/a/own%sx", b"/one%sother"):  # no other route has these
            assert exchange(srv, get(path % slash)).endswith(b"fine"), path
            assert seen[-1]["PATH_INFO"] == (path % b"/").decode()
            assert seen[-1]["REQUEST_URI"] == (path % slash).decode()


def test_several_slashes_do_not_lead_past_another_route(serve: Any, way: Way) -> None:
    """Werkzeug takes them for one."""
    seen: list[Environ] = []
    app = Application(middlewares=[] if way.direct else [way.middleware()])
    app.add_route("*", "/own/{path:.*}", lambda request: Response(status=403))
    app.add_route("GET", "/one/page", lambda request: Response(status=403))
    mount_wsgi(app, answering([b"fine"], seen=seen))
    with serve(app, mode=way.mode, access_log=AccessLogConfig(enabled=False)) as srv:
        for path in (b"//own/x", b"///own//x", b"/one//page", b"/%2Fown/x", b"//own%2Fx", b"//one/page?q=1"):
            assert exchange(srv, get(path)).startswith(b"HTTP/1.1 404"), path
        assert not seen
        for path in (b"//a", b"/a//b", b"/x//own/x", b"/proxy/http://own/x", b"//"):
            assert exchange(srv, get(path)).endswith(b"fine"), path
            assert seen[-1]["PATH_INFO"] == path.decode()


@pytest.mark.parametrize("mode", [ExecutionMode.AUTO, ExecutionMode.THREADED])
def test_the_hardened_profile_holds(serve: Any, mode: ExecutionMode) -> None:
    called: list[Environ] = []
    app = Application(config=HardenedServerConfig())
    mount_wsgi(app, answering([b"fine"], seen=called))
    with serve(app, mode=mode) as srv:
        for target in (b"//x", b"/a%2Fb", b"/a/../b"):
            assert exchange(srv, get(target)).startswith(b"HTTP/1.1 404"), target
        request = get(b"/", b"Content-Length: 2000000", method=b"POST")
        assert exchange(srv, request).startswith(b"HTTP/1.1 413")
        assert not called
        status, headers, _ = split(exchange(srv, get()))
    assert status == b"HTTP/1.1 200 OK"
    assert "x-content-type-options" in headers


def test_an_upgrade_is_an_ordinary_request(run: Any) -> None:
    with run(answering([b"plain"])) as srv:
        answer = exchange(
            srv,
            b"GET / HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
            b"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
        )
    assert answer.startswith(b"HTTP/1.1 200")
    assert answer.endswith(b"plain")


def test_context_variables_do_not_reach_the_next_request(run: Any) -> None:
    import contextvars

    var: contextvars.ContextVar[int] = contextvars.ContextVar("var", default=0)
    found: list[int] = []

    def app(environ: Environ, start_response: Any) -> list[bytes]:
        found.append(var.get())
        var.set(1)
        start_response("200 OK", TEXT)
        return [b""]

    with run(app) as srv:
        for _ in range(5):
            exchange(srv, get())
    assert found == [0] * 5


def test_nothing_of_a_request_is_kept(run: Any) -> None:
    """Without the garbage collector's help."""
    import gc

    class Result(Body):
        pass

    def app(environ: Environ, start_response: Any) -> Any:
        write = start_response("200 OK", TEXT)
        environ["wsgi.input"].read(1)
        if environ["PATH_INFO"] == "/write":
            write(b"x")
        return Result(b"abcd") if environ["PATH_INFO"] == "/one" else Result(b"ab", b"cd")

    def found() -> list[Any]:
        kinds = ("Result", "InputStream", "GatewayCall", "SyncRequest", "AsyncRequest", "Exchange", "StartResponse")
        return [o for o in gc.get_objects() if type(o).__name__ in kinds]

    def left() -> set[str]:
        return {type(o).__name__ for o in found() if id(o) not in before}

    with run(app) as srv:
        gc.collect()
        gc.disable()
        others = found()  # of other tests; kept, so that no new object gets an id of theirs
        before = {id(o) for o in others}
        try:
            for path in (b"/", b"/one", b"/write"):
                exchange(srv, get(path))
                exchange(srv, get(path, method=b"POST", body=b"x" * 300_000))
            assert eventually(lambda: not left()), left()
        finally:
            gc.enable()


# ------------------------------------------------------------ the server around it
@pytest.mark.parametrize("mode", [ExecutionMode.AUTO, ExecutionMode.THREADED])
async def test_an_async_server(mode: ExecutionMode) -> None:
    app = Application()
    mount_wsgi(app, echo)
    config = ServerConfig(
        listen=[ListenConfig(host="127.0.0.1", port=0)],
        execution=ExecutionConfig(mode=mode),
        access_log=AccessLogConfig(enabled=False),
    )
    server = AsyncServer(app, config)
    await server.start()
    try:
        async with AsyncClient(config=ClientConfig(trust_env=False)) as client:
            answer = await client.post(f"http://127.0.0.1:{server.addresses[0].port}/", content=b"abc")
            assert (answer.status_code, answer.content) == (200, b"abc")
    finally:
        await server.stop()


def test_a_unix_domain_socket(run: Any, tmp_path: Path) -> None:
    seen: list[Environ] = []
    path = tmp_path / "s"
    with run(answering([b"fine"], seen=seen)) as srv:
        srv.server.start_unix_listener(UnixListenConfig(path=path))
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(WAIT)
            sock.connect(str(path))
            sock.sendall(get())
            data = b""
            while chunk := sock.recv(65536):
                data += chunk
    assert data.endswith(b"fine")
    assert "REMOTE_ADDR" not in seen[0]
    assert "REMOTE_PORT" not in seen[0]


def test_a_stop_waits_for_close(run: Any) -> None:
    """What an application puts off until after its response gets done."""
    started, ended = threading.Event(), threading.Event()

    def work() -> None:
        started.set()
        time.sleep(0.3)
        ended.set()

    with run(answering(Body(b"fine", then=work))) as srv:
        assert b"fine" in exchange(srv, get())
        assert started.wait(WAIT)
        assert not ended.is_set()
    assert ended.is_set()


# ------------------------------------------------------------ PEP 3333, and the package
def test_the_validator_of_the_standard_library(run: Any, caplog: pytest.LogCaptureFixture) -> None:
    def app(environ: Environ, start_response: Any) -> Any:
        environ["wsgi.input"].read(5)
        environ["wsgi.input"].readline()
        for _ in environ["wsgi.input"]:
            pass
        start_response("200 OK", [("Content-Type", "text/plain"), ("Content-Length", "4")])
        return [b"ab", b"cd"]

    with run(validator(app)) as srv:
        for request in (get(b"/a%2Fb?x"), get(method=b"POST", body=b"a\nb\nc\nd\ne")):
            assert split(exchange(srv, request))[2] == b"abcd", errors_logged(caplog)
    assert not errors_logged(caplog)


class Instances:
    """PEP 3333: the application is a class, and its instances are the responses."""

    def __init__(self, environ: Environ, start_response: Any) -> None:
        self.start = start_response

    def __iter__(self) -> Iterator[bytes]:
        self.start("200 OK", TEXT)
        yield b"of a class"


def test_a_class_as_the_application(run: Any) -> None:
    with run(Instances) as srv:
        assert b"of a class" in exchange(srv, get())


@pytest.mark.parametrize("wrong", [None, "module:app", object])
def test_what_is_no_application(wrong: Any) -> None:
    with pytest.raises(TypeError, match="WSGI application"):
        mount_wsgi(Application(), wrong)


def test_an_asgi_application_is_refused() -> None:
    async def function(scope: Any, receive: Any, send: Any) -> None: ...

    async def generator(environ: Any, start_response: Any) -> Any:
        yield b""

    class Framework:
        async def __call__(self, scope: Any, receive: Any, send: Any) -> None: ...

    for wrong in (function, generator, Framework()):
        with pytest.raises(TypeError, match=r"wirehawk\.asgi"):
            mount_wsgi(Application(), wrong)  # type: ignore[arg-type]


@pytest.mark.parametrize("path", ["shop", "/{id}", "/a%20b", "/caf\xe9"])
def test_a_path_that_can_not_be_mounted(path: str) -> None:
    with pytest.raises(ValueError, match="path must"):
        mount_wsgi(Application(), answering([b""]), path)


@pytest.mark.parametrize("script_name", ["shop", "/a%20b", "/caf\xe9"])
def test_a_script_name_that_is_wrong(script_name: str) -> None:
    with pytest.raises(ValueError, match="script_name"):
        WSGIConfig(script_name=script_name)
    with pytest.raises(TypeError, match="script_name"):
        WSGIConfig(script_name=5)  # type: ignore[arg-type]


def test_it_uses_two_private_modules_of_the_server() -> None:
    """And the others nothing of it: who doesn't install it has no cost."""
    root = Path(__file__).parent.parent

    def imports(file: Path) -> Iterator[str]:
        for node in ast.walk(ast.parse(file.read_text())):
            if isinstance(node, ast.ImportFrom) and not node.level:
                yield from (f"{node.module}.{alias.name}" for alias in node.names)
            elif isinstance(node, ast.Import):
                yield from (alias.name for alias in node.names)

    for package in wirehawk.wsgi.__path__:
        for file in Path(package).rglob("*.py"):
            for name in imports(file):
                private = name.startswith("wirehawk") and "._" in name
                assert not private or name.startswith(("wirehawk.web._gateway.", "wirehawk.web._launch.")), (
                    f"{file.name} imports {name}"
                )
    for folder in ("server", "client", "asgi", "core/python"):
        for file in (root / folder).rglob("*.py"):
            assert not any("wirehawk.wsgi" in name for name in imports(file)), file
