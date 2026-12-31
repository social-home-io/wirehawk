"""Static typing checks for ``Application(runtime_routes=True)`` and ``RouteUpdate`` (mypy --strict, not pytest)."""

from __future__ import annotations

from typing import assert_type

from wirehawk.web import (
    Application,
    AsyncRequest,
    AsyncView,
    AuthPolicy,
    Response,
    Route,
    Router,
    RouteTableDef,
    RouteUpdate,
    SyncRequest,
    SyncView,
)


async def async_handler(request: AsyncRequest) -> Response:
    return Response()


def sync_handler(request: SyncRequest) -> Response:
    return Response()


class Async(AsyncView):
    async def get(self) -> Response:
        return Response()


class Sync(SyncView):
    def get(self) -> Response:
        return Response()


app = Application(runtime_routes=True)
assert_type(app.runtime_routes, bool)
assert_type(app.router.runtime_routes, bool)
assert_type(Router(runtime_routes=True).update_routes(), RouteUpdate)
assert_type(app.update_routes(), RouteUpdate)

# The same from blocking and asyncio code: a plain context manager, with what Application registers routes with.
with app.update_routes() as update:
    assert_type(update, RouteUpdate)
    assert_type(update.add_route("GET", "/a", async_handler, name="a", auth_policy=AuthPolicy.PUBLIC), Route)
    assert_type(update.add_route("GET", "/s", sync_handler, permissions=["read"]), Route)
    assert_type(update.add_view("/view", Async), Route)
    assert_type(update.add_view("/sync-view", Sync), Route)
    assert_type(update.add_static("/files", "files", index=None, cache_control="no-cache"), Route)
    assert_type(update.add_static("/hls", "hls", content_types={".ts": "video/mp2t"}), Route)
    assert_type(update.add_static("/ui", "dist", precompressed=("br", "gzip")), Route)
    assert_type(update.add_routes(RouteTableDef()), None)
    assert_type(update.remove(app.router.named("old")), None)
    assert_type(update.added, tuple[Route, ...])
    assert_type(update.removed, tuple[Route, ...])

    # Decorators keep the type of what they decorate, as on the application.
    @update.get("/deco/{id}")
    async def decorated(request: AsyncRequest) -> Response:
        return Response()

    @update.post("/deco")
    def decorated_sync(request: SyncRequest) -> Response:
        return Response()

    @update.websocket("/ws")
    async def socket(request: AsyncRequest) -> None:
        return None

    assert_type(decorated_sync(SyncRequest.__new__(SyncRequest)), Response)


async def decorated_stays_async(request: AsyncRequest) -> None:
    assert_type(await decorated(request), Response)


async def from_asyncio() -> None:
    with app.update_routes() as update:
        assert_type(update.add_route("GET", "/late", async_handler), Route)


def from_a_thread() -> None:
    with app.update_routes() as update:
        assert_type(update.add_route("GET", "/late", sync_handler), Route)


update.remove("name")  # type: ignore[arg-type]
Application(runtime_routes="yes")  # type: ignore[arg-type]
