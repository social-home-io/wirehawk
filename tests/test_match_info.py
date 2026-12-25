"""``request.match_info``: made once per request, and nothing that a request does to it reaches another one."""

from __future__ import annotations

import functools
import logging
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import pytest
from wirehawk.client import ClientConfig, HTTPVersion, SyncClient
from wirehawk.web import (
    AccessLogConfig,
    Application,
    CORSConfig,
    ExecutionMode,
    MatchInfo,
    Request,
    Response,
    Route,
    ServerConfig,
    StreamResponse,
    _dispatch,
)

CFG = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_1_1)
APP = "https://app.example"


@dataclass(frozen=True)
class Form:
    """The execution mode, and how the handlers are written."""

    mode: ExecutionMode
    async_handler: bool

    def handler(self, run: Callable[..., Any]) -> Callable[..., Any]:
        return as_async(run) if self.async_handler else run

    def around(self, run: Callable[..., Any]) -> Callable[..., Any]:
        """A hook in the form of the mode."""
        return run if self.mode is ExecutionMode.THREADED else as_async(run)


forms = pytest.mark.parametrize(
    "form",
    [
        pytest.param(Form(ExecutionMode.AUTO, True), id="auto-async"),
        pytest.param(Form(ExecutionMode.AUTO, False), id="auto-sync"),
        pytest.param(Form(ExecutionMode.THREADED, False), id="threaded"),
    ],
)


def as_async(function: Callable[..., Any]) -> Callable[..., Any]:
    @functools.wraps(function)
    async def call(*args: Any) -> Any:
        return function(*args)

    return call


def middleware(form: Form, before: Callable[[Request], None]) -> Any:
    async def async_mw(request: Any, handler: Any) -> StreamResponse:
        before(request)
        return await handler(request)

    def sync_mw(request: Any, handler: Any) -> StreamResponse:
        before(request)
        return handler(request)

    return sync_mw if form.mode is ExecutionMode.THREADED else async_mw


def preflight(method: str) -> dict[str, str]:
    return {"Origin": APP, "Access-Control-Request-Method": method}


#: The request; its status; what the first code that sees it finds: parameters, route, allowed methods.
REQUESTS: list[tuple[str, str, dict[str, str], int, tuple[dict[str, str], str | None, list[str]]]] = [
    ("GET", "/", {}, 200, ({}, "/", [])),
    ("HEAD", "/", {}, 200, ({}, "/", [])),
    ("GET", "/items/7", {}, 200, ({"id": "7"}, "/items/{id}", [])),
    ("POST", "/", {}, 405, ({}, None, ["GET"])),
    ("GET", "/none", {}, 404, ({}, None, [])),
    ("GET", "/x//y", {}, 404, ({}, None, [])),  # strict_paths
    ("GET", "/", {"X-Forwarded-For": "10.0.0.1"}, 400, ({}, None, [])),  # strict_forwarded
    ("GET", "/private", {}, 403, ({}, "/private", [])),  # networks
    ("OPTIONS", "/", preflight("GET"), 204, ({}, "/", [])),
    ("OPTIONS", "/items/7", preflight("GET"), 204, ({"id": "7"}, "/items/{id}", [])),
    ("OPTIONS", "/", preflight("DELETE"), 405, ({}, None, ["GET"])),
    ("OPTIONS", "/none", preflight("GET"), 404, ({}, None, [])),
]


@forms
@pytest.mark.parametrize("wrapped", [False, True], ids=["bare", "middleware"])
@pytest.mark.parametrize("hooked", [False, True], ids=["", "hook"])
def test_what_a_request_does_to_it_stays_there(
    serve, form: Form, wrapped: bool, hooked: bool, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO, "wirehawk.access")
    seen: list[tuple[dict[str, str], str | None, list[str]]] = []

    def spoil(request: Request) -> None:
        info = request.match_info
        if "seen" not in request:
            request["seen"] = True
            seen.append((dict(info), None if info.route is None else info.route.path, sorted(info.allowed)))
        info["spoiled"] = "1"

    def run(request: Request) -> Response:
        spoil(request)
        return Response(text="ok")

    def access_line(request: Request, response: StreamResponse | None, duration: float) -> None:
        spoil(request)
        # Nobody looks at these after this. The 404 or 405 of a middleware app goes by them.
        request.match_info.route, request.match_info.allowed = None, frozenset({"SPOILED"})

    app = Application(
        config=ServerConfig(
            access_log=AccessLogConfig(enabled=True, formatter=access_line),
            strict_paths=True,
            strict_forwarded=True,
        ),
        middlewares=[middleware(form, spoil)] if wrapped else [],
        cors=CORSConfig(allowed_origins=[APP]),
    )
    app.add_route("GET", "/", form.handler(run))
    app.add_route("GET", "/items/{id}", form.handler(run))
    app.add_route("GET", "/private", form.handler(run), networks=["10.0.0.0/8"])
    if hooked:
        app.on_response_prepare.append(form.around(lambda request, response: spoil(request)))
    with serve(app, mode=form.mode) as server, SyncClient(CFG) as client:
        for _ in range(2):
            for method, path, headers, status, _ in REQUESTS:
                response = client.request(method, server.url() + path, headers=headers)
                assert response.status_code == status, (method, path)
    # The line of a request is written after its answer: read once the server has stopped.
    assert sorted(map(repr, seen)) == sorted(repr(found) for *_, found in REQUESTS * 2)


@forms
def test_a_request_gets_one(serve, form: Form, monkeypatch: pytest.MonkeyPatch) -> None:
    made: list[MatchInfo] = []

    class Counted(MatchInfo):
        __slots__ = ()

        def __init__(self, *args: Any) -> None:
            super().__init__(*args)
            made.append(self)

    monkeypatch.setattr(_dispatch, "MatchInfo", Counted)
    app = Application()
    app.add_route("GET", "/{id}", form.handler(lambda request: Response(text=request.match_info["id"])))
    with serve(app, mode=form.mode) as server, SyncClient(CFG) as client:
        assert client.get(f"{server.url()}/7").text == "7"
        assert client.get(f"{server.url()}/8").text == "8"
    assert made == [{"id": "7"}, {"id": "8"}]


def test_a_failing_lookup_is_answered_without_a_route(serve, caplog: pytest.LogCaptureFixture) -> None:
    class Broken(Route):
        def match(self, path: str) -> dict[str, str] | None:
            raise RuntimeError("no luck")

    found: list[MatchInfo] = []
    app = Application()
    app.router.add(Broken("GET", "/{id}", lambda request: Response()))
    app.on_response_prepare.append(lambda request, response: found.append(request.match_info))
    with serve(app, mode=ExecutionMode.THREADED) as server, SyncClient(CFG) as client:
        assert [client.get(f"{server.url()}/7").status_code for _ in range(2)] == [500, 500]
    first, second = found
    assert first == second == {} and first is not second
    assert first.route is None and "Error handling GET (no route)" in caplog.text


@pytest.mark.parametrize("params", [None, {}, {"id": "7"}])
def test_match_info_takes_a_mapping_or_none(params: dict[str, str] | None) -> None:
    info = MatchInfo(None, params)
    assert info == (params or {}) and info.route is None and info.allowed == frozenset()
    info["more"] = "1"
    assert params is None or "more" not in params
