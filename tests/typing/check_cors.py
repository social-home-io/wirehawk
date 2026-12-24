"""Static typing checks for ``CORSConfig`` and the ``cors`` options (mypy --strict, not pytest)."""

from __future__ import annotations

from typing import assert_type

from wirehawk.web import (
    Application,
    AsyncRequest,
    AsyncView,
    CORSConfig,
    Response,
    RouteTableDef,
    SyncRequest,
    SyncView,
)

cors = CORSConfig(
    allowed_origins=["https://app.example"],
    allowed_methods={"GET", "PUT"},
    allowed_headers=("Content-Type",),
    expose_headers=frozenset({"ETag"}),
    allow_credentials=True,
    max_age=600,
)
app = Application(cors=cors)
assert_type(app.cors, CORSConfig | None)
routes = RouteTableDef()


@app.get("/async", cors=cors)
async def async_handler(request: AsyncRequest) -> Response:
    return Response()


@routes.put("/sync", cors=cors)
def sync_handler(request: SyncRequest) -> Response:
    return Response()


class AView(AsyncView):
    async def get(self) -> Response:
        return Response()


class SView(SyncView):
    def get(self) -> Response:
        return Response()


app.add_view("/a", AView, cors=cors)
app.add_view("/s", SView, cors=cors)
app.add_route("GET", "/route", sync_handler, cors=None)
app.add_static("/static", ".", cors=cors)

CORSConfig()  # type: ignore[call-arg]
CORSConfig(["https://app.example"])  # type: ignore[call-arg]
CORSConfig(allowed_origins=None)  # type: ignore[arg-type]
app.get("/", cors="https://app.example")  # type: ignore[arg-type]
