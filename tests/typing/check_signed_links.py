"""Static typing checks for ``SignedLinks`` (mypy --strict, not pytest)."""

from __future__ import annotations

from typing import assert_type

from wirehawk.web import (
    Application,
    AsyncRequest,
    AsyncView,
    AuthPolicy,
    NetworkList,
    Request,
    Response,
    RouteTableDef,
    SignedLinks,
    SignedRequests,
    SyncRequest,
    SyncView,
)

links = SignedLinks(bytes(32))
SignedLinks(bytes(32), clock=lambda: 1.0)
app = Application()
assert_type(links.sign("/a", 60), str)
links.sign("/a", expires_in=0.5)
links.sign("/a", 60, subject="session-7")


def session_is_valid(request: Request, session: str) -> bool:
    return request.is_websocket or session == "session-7"


async def session_is_valid_async(request: AsyncRequest, session: str) -> bool:
    return True


async def session_is_valid_either(request: Request, session: str) -> bool:
    return True


def session_is_valid_sync(request: SyncRequest, session: str) -> bool:
    return True


def subject_only(session: str) -> bool:
    return True


def no_bool(request: Request, session: str) -> str:
    return session


async def no_bool_async(request: AsyncRequest, session: str) -> str:
    return session


SignedLinks(bytes(32), check_subject=session_is_valid)
SignedLinks(bytes(32), check_subject=session_is_valid_async)
SignedLinks(bytes(32), check_subject=session_is_valid_either)
SignedLinks(bytes(32), check_subject=session_is_valid_sync)


@app.get("/async", auth_policy=AuthPolicy.PUBLIC)
async def async_handler(request: AsyncRequest) -> Response:
    links.check(request)
    return Response()


@app.get("/sync", auth_policy=AuthPolicy.PUBLIC)
def sync_handler(request: SyncRequest) -> Response:
    links.check(request)
    return Response()


def either(request: Request) -> bool:
    assert_type(links.subject(request), str | None)
    return assert_type(links.is_valid(request), bool)


routes = RouteTableDef()


@app.get("/signed-async", auth_policy=AuthPolicy.PUBLIC, signed=links)
async def signed_async(request: AsyncRequest) -> Response:
    return Response()


@routes.head("/signed-sync", permissions=["read"], signed=links)
def signed_sync(request: SyncRequest) -> Response:
    return Response()


class AView(AsyncView):
    async def get(self) -> Response:
        return Response()


class SView(SyncView):
    def get(self) -> Response:
        return Response()


app.view("/view", signed=links)(AView)
app.add_view("/a", AView, signed=links)
app.router.add_view("/s", SView, signed=links)
app.add_static("/static", ".", signed=links)
app.router.add_route("GET", "/router", signed_async, signed=None)
app.add_route("GET", "/lan", signed_async, networks=["10.0.0.0/8"], signed=links)
app.add_view("/lan-view", SView, networks=("fd00::/8",), signed=links)
app.add_route("GET", "/list", signed_async, networks=NetworkList(), signed=links)
app.add_view("/list-view", SView, networks=NetworkList(["10.0.0.0/8"]), signed=links)
assert_type(app.add_route("GET", "/route", signed_sync, signed=links).signed, SignedLinks | SignedRequests | None)

app.get("/", signed=True)  # type: ignore[arg-type]
app.add_static("/s", ".", signed=bytes(32))  # type: ignore[arg-type]
app.websocket("/ws", signed=links)  # type: ignore[call-arg]
SignedLinks("0" * 32)  # type: ignore[arg-type]
links.sign("/a")  # type: ignore[call-arg]
links.sign(b"/a", 60)  # type: ignore[arg-type]
links.sign("/a", 60, "session-7")  # type: ignore[call-arg]
links.sign("/a", 60, subject=7)  # type: ignore[arg-type]
SignedLinks(bytes(32), check_subject=subject_only)  # type: ignore[arg-type]
SignedLinks(bytes(32), check_subject=no_bool)  # type: ignore[arg-type]
SignedLinks(bytes(32), check_subject=no_bool_async)  # type: ignore[arg-type]
