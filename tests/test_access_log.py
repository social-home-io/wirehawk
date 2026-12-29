"""Access log: the pluggable formatter (``AccessLogConfig.formatter``), ``log_safe``, failure handling."""

from __future__ import annotations

import logging
import re
import threading

import pytest
from wirehawk.client import ClientConfig, HTTPVersion, SyncClient
from wirehawk.web import (
    AccessLogConfig,
    Application,
    AsyncMiddleware,
    AsyncRequest,
    ExecutionMode,
    HTTPForbidden,
    Request,
    Response,
    StreamResponse,
    SyncRequest,
    WSMsgType,
    format_access_log,
    log_safe,
)
from wirehawk.web.middleware import AsyncHandler

CFG = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_1_1)
DEFAULT_LINE = re.compile(r'^127\.0\.0\.1 "(\S+) (\S+) HTTP/1\.1" (\d{3}) \d+\.\d{3}ms$')


class Recorder:
    """A formatter that records its calls (from any thread)."""

    def __init__(self, result: str | None = "line") -> None:
        self.result = result
        self.calls: list[tuple[str, str, int | None, float]] = []
        self.lock = threading.Lock()

    def __call__(self, request: Request, response: StreamResponse | None, duration: float) -> str | None:
        with self.lock:
            self.calls.append(
                (request.method, request.raw_path, None if response is None else response.status, duration)
            )
        return None if self.result is None else f"{self.result} {request.raw_path}"


def _app(sync: bool) -> Application:
    app = Application()

    if sync:

        @app.get("/ok")
        def ok(request: SyncRequest) -> Response:
            return Response(text="ok")

        @app.get("/boom")
        def boom(request: SyncRequest) -> Response:
            raise RuntimeError("boom")

        @app.get("/forbidden")
        def forbidden(request: SyncRequest) -> Response:
            raise HTTPForbidden()

        @app.websocket("/ws")
        def ws(request: SyncRequest) -> None:
            request.websocket().close()

    else:

        @app.get("/ok")
        async def ok(request: AsyncRequest) -> Response:
            return Response(text="ok")

        @app.get("/boom")
        async def boom(request: AsyncRequest) -> Response:
            raise RuntimeError("boom")

        @app.get("/forbidden")
        async def forbidden(request: AsyncRequest) -> Response:
            raise HTTPForbidden()

        @app.websocket("/ws")
        async def ws(request: AsyncRequest) -> None:
            await (await request.websocket()).close()

    return app


class _Passthrough(AsyncMiddleware):
    async def __call__(self, request: AsyncRequest, handler: AsyncHandler) -> StreamResponse:
        return await handler(request)


MODES = pytest.mark.parametrize(
    ("sync", "mode", "middleware"),
    [
        (False, ExecutionMode.AUTO, False),
        (False, ExecutionMode.AUTO, True),
        (True, ExecutionMode.AUTO, False),
        (True, ExecutionMode.AUTO, True),
        (True, ExecutionMode.THREADED, False),
    ],
    ids=["async", "async-mw", "sync-auto", "sync-auto-mw", "threaded"],
)

#: Every behaviour holds for async handlers and for sync handlers in AUTO and THREADED mode.
HANDLERS = pytest.mark.parametrize(
    ("sync", "mode"),
    [(False, ExecutionMode.AUTO), (True, ExecutionMode.AUTO), (True, ExecutionMode.THREADED)],
    ids=["async", "sync-auto", "threaded"],
)


def _exercise(srv) -> None:
    with SyncClient(config=CFG, base_url=srv.url()) as c:
        assert c.get("/ok?token=secret").text == "ok"
        assert c.get("/boom").status_code == 500
        assert c.get("/forbidden").status_code == 403
        assert c.get("/missing").status_code == 404
        assert c.post("/ok").status_code == 405
        with c.websocket(srv.url().replace("http", "ws") + "/ws") as ws:
            assert ws.receive().type is WSMsgType.CLOSE


EXPECTED = [
    ("GET", "/boom", 500),
    ("GET", "/forbidden", 403),
    ("GET", "/missing", 404),
    ("GET", "/ok", 200),  # raw_path: the query string is not part of it
    ("GET", "/ws", None),
    ("POST", "/ok", 405),
]


@MODES
def test_formatter_sees_every_exchange(serve, caplog, sync, mode, middleware):
    app = _app(sync)
    if middleware:
        app.middlewares.append(_Passthrough())
    rec = Recorder()
    cfg = AccessLogConfig(enabled=True, formatter=rec)
    with caplog.at_level(logging.INFO, logger="wirehawk.access"), serve(app, mode=mode, access_log=cfg) as srv:
        _exercise(srv)
    assert sorted(call[:3] for call in rec.calls) == EXPECTED
    assert all(isinstance(call[3], float) and 0 <= call[3] < 30 for call in rec.calls)
    lines = sorted(r.getMessage() for r in caplog.records if r.name == "wirehawk.access")
    assert lines == sorted(f"line {path}" for _, path, _ in EXPECTED)


@MODES
def test_default_format_is_unchanged(serve, caplog, sync, mode, middleware):
    """No formatter: the built-in line (and its lazy %-args), 404/405 included on every path."""
    app = _app(sync)
    if middleware:
        app.middlewares.append(_Passthrough())
    with (
        caplog.at_level(logging.INFO, logger="wirehawk.access"),
        serve(app, mode=mode, access_log=AccessLogConfig(enabled=True)) as srv,
    ):
        _exercise(srv)
    records = [r for r in caplog.records if r.name == "wirehawk.access"]
    assert all(r.msg == '%s "%s %s %s" %d %.3fms' for r in records)
    parsed = sorted(DEFAULT_LINE.match(r.getMessage()).groups() for r in records)  # type: ignore[union-attr]
    assert parsed == [(m, p, str(s or 101)) for m, p, s in EXPECTED]


@HANDLERS
def test_format_access_log_matches_the_default_line(serve, caplog, sync, mode):
    """``formatter=format_access_log`` gives the same text as no formatter (so it can be wrapped)."""
    app = _app(sync)
    seen: list[tuple[str, str]] = []

    def wrap(request: Request, response: StreamResponse | None, duration: float) -> str:
        if request.raw_path == "/ws":
            assert response is None and request.aborted is False
        line = format_access_log(request, response, duration)
        seen.append((line, f"{duration * 1000:.3f}ms"))
        return line

    with (
        caplog.at_level(logging.INFO, logger="wirehawk.access"),
        serve(app, mode=mode, access_log=AccessLogConfig(enabled=True, formatter=wrap)) as srv,
    ):
        _exercise(srv)
    lines = [r.getMessage() for r in caplog.records if r.name == "wirehawk.access"]
    assert len(seen) == len(EXPECTED)
    # Sorted: a line is logged after its response went out, so two worker threads may swap theirs.
    assert sorted(lines) == sorted(line for line, _ in seen)
    for line, ms in seen:
        assert DEFAULT_LINE.match(line), line
        assert line.endswith(" " + ms)


def test_format_access_log_escapes_the_path():
    class FakeRequest:
        app = Application()
        _config = app.config
        aborted = False
        method = "GET"
        raw_path = '/a"\r\nforged'
        http_version = "HTTP/1.1"

        class remote_address:
            host = "10.0.0.1"

    line = format_access_log(FakeRequest(), None, 0.0012345)  # type: ignore[arg-type]
    assert line == '10.0.0.1 "GET /a\\"\\x0d\\x0aforged HTTP/1.1" 101 1.234ms'


@HANDLERS
def test_formatter_returning_none_skips_the_line(serve, caplog, sync, mode):
    rec = Recorder(result=None)
    with (
        caplog.at_level(logging.INFO, logger="wirehawk.access"),
        serve(_app(sync), mode=mode, access_log=AccessLogConfig(enabled=True, formatter=rec)) as srv,
        SyncClient(config=CFG, base_url=srv.url()) as c,
    ):
        assert c.get("/ok").text == "ok"
    assert len(rec.calls) == 1
    assert not [r for r in caplog.records if r.name == "wirehawk.access"]


@HANDLERS
def test_formatter_line_is_not_percent_formatted(serve, caplog, sync, mode):
    def fmt(request: Request, response: StreamResponse | None, duration: float) -> str:
        return "100% %s %d done"

    with (
        caplog.at_level(logging.INFO, logger="wirehawk.access"),
        serve(
            _app(sync), mode=mode, access_log=AccessLogConfig(enabled=True, formatter=fmt, level=logging.WARNING)
        ) as srv,
        SyncClient(config=CFG, base_url=srv.url()) as c,
    ):
        assert c.get("/ok").text == "ok"
    (record,) = [r for r in caplog.records if r.name == "wirehawk.access"]
    assert (record.getMessage(), record.levelno) == ("100% %s %d done", logging.WARNING)


@HANDLERS
@pytest.mark.parametrize("bad", ["raises", "not-a-str"])
def test_failing_formatter_does_not_break_requests(serve, caplog, sync, mode, bad):
    calls = 0

    def fmt(request: Request, response: StreamResponse | None, duration: float) -> str:
        nonlocal calls
        calls += 1
        if bad == "raises":
            raise ValueError("formatter bug")
        return b"bytes"  # type: ignore[return-value]

    with (
        caplog.at_level(logging.INFO),
        serve(_app(sync), mode=mode, access_log=AccessLogConfig(enabled=True, formatter=fmt)) as srv,
        SyncClient(config=CFG, base_url=srv.url()) as c,
    ):
        for _ in range(3):
            assert c.get("/ok").text == "ok"
        assert c.get("/boom").status_code == 500
    assert calls == 4
    assert not [r for r in caplog.records if r.name == "wirehawk.access"]
    errors = [r for r in caplog.records if r.name == "wirehawk.web" and "access log formatter" in r.getMessage()]
    assert len(errors) == 1, [r.getMessage() for r in errors]  # rate-limited: once per interval
    assert errors[0].levelno == logging.ERROR
    assert errors[0].exc_info is not None
    assert errors[0].exc_info[0] is (ValueError if bad == "raises" else TypeError)


def test_formatter_errors_are_rate_limited(caplog):
    from wirehawk.web._dispatch import _ErrorRateLimit

    now = [1000.0]
    limiter = _ErrorRateLimit(interval=60.0, clock=lambda: now[0])
    with caplog.at_level(logging.ERROR, logger="wirehawk.web"):
        for step in (0, 1, 1, 70, 1):
            now[0] += step
            try:
                raise ValueError("x")
            except ValueError as exc:
                limiter.report(exc)
    messages = [r.getMessage() for r in caplog.records]
    assert len(messages) == 2, messages
    assert "suppressed" not in messages[0]
    assert "2 more failure(s) suppressed" in messages[1]


@HANDLERS
def test_disabled_access_log_never_calls_the_formatter(serve, caplog, sync, mode):
    rec = Recorder()
    with (
        caplog.at_level(logging.DEBUG),
        serve(_app(sync), mode=mode, access_log=AccessLogConfig(enabled=False, formatter=rec)) as srv,
    ):
        _exercise(srv)
    assert rec.calls == []
    assert not [r for r in caplog.records if r.name == "wirehawk.access"]


@HANDLERS
def test_formatter_skipped_when_the_logger_drops_the_level(serve, caplog, sync, mode):
    rec = Recorder()
    cfg = AccessLogConfig(enabled=True, formatter=rec, logger="wirehawk.test.quiet", level=logging.DEBUG)
    with (
        caplog.at_level(logging.INFO, logger="wirehawk.test.quiet"),
        serve(_app(sync), mode=mode, access_log=cfg) as srv,
        SyncClient(config=CFG, base_url=srv.url()) as c,
    ):
        assert c.get("/ok").text == "ok"
    assert rec.calls == []


def test_formatter_must_be_callable():
    with pytest.raises(TypeError, match="formatter"):
        AccessLogConfig(formatter="%a %r")  # type: ignore[arg-type]


def test_formatter_is_a_plain_function():
    """Nothing would await it: each line would be missing."""

    async def later(request: object, response: object, duration: float) -> str:
        raise AssertionError("called")

    with pytest.raises(TypeError, match="formatter must be a plain def"):
        AccessLogConfig(formatter=later)  # type: ignore[arg-type]


def test_log_safe_is_public():
    assert log_safe('/x"\x1b') == '/x\\"\\x1b'


def test_access_log_config_type_hints_resolve_at_runtime():
    import collections.abc
    import typing

    hints = typing.get_type_hints(AccessLogConfig)
    (callable_type, none_type) = typing.get_args(hints["formatter"])
    assert none_type is type(None)
    assert typing.get_origin(callable_type) is collections.abc.Callable
    assert typing.get_args(callable_type)[0] == [Request, StreamResponse | None, float]
    assert typing.get_type_hints(format_access_log)["request"] is Request


@HANDLERS
def test_redacting_formatter_uses_the_decoded_route(serve, caplog, sync, mode):
    """The guide's advice: redact from ``match_info`` (decoded), not with a regex on ``raw_path``."""
    app = Application()
    if sync:

        @app.get("/join/{token}")
        def join_sync(request: SyncRequest) -> Response:
            return Response(text="joined")

    else:

        @app.get("/join/{token}")
        async def join(request: AsyncRequest) -> Response:
            return Response(text="joined")

    def redact(request: Request, response: StreamResponse | None, duration: float) -> str:
        route = request.match_info.route
        if route is not None and "token" in request.match_info:
            path = route.path.replace("{token}", "***")
        else:
            path = log_safe(request.raw_path)
        return f"{request.method} {path}"

    with (
        caplog.at_level(logging.INFO, logger="wirehawk.access"),
        serve(app, mode=mode, access_log=AccessLogConfig(enabled=True, formatter=redact)) as srv,
        SyncClient(config=CFG, base_url=srv.url()) as c,
    ):
        assert c.get("/join/SECRET").text == "joined"
        assert c.get("/%6Aoin/SECRET").text == "joined"  # escapes a regex on the raw path
    lines = [r.getMessage() for r in caplog.records if r.name == "wirehawk.access"]
    assert lines == ["GET /join/***", "GET /join/***"]
