"""Typing of ``cross_site`` on applications and routes, in both forms."""

from __future__ import annotations

from typing import assert_type

from wirehawk.web import (
    Application,
    AsyncRequest,
    AsyncView,
    CrossSite,
    CrossSiteConfig,
    Response,
    Route,
    RouteTableDef,
    SyncRequest,
    SyncView,
)

app = Application(cross_site=CrossSiteConfig(trusted_origins=["https://admin.example"]))
assert_type(app.cross_site, CrossSiteConfig | None)
Application(cross_site=None)
CrossSiteConfig(trusted_origins=frozenset({"https://admin.example"}))
routes = RouteTableDef()


@app.post("/async", cross_site=CrossSite.ALLOW)
async def async_hook(request: AsyncRequest) -> Response:
    return Response()


@routes.put("/sync", cross_site=CrossSite.CHECK)
def sync_hook(request: SyncRequest) -> Response:
    return Response()


class AView(AsyncView):
    async def post(self) -> Response:
        return Response()


class SView(SyncView):
    def post(self) -> Response:
        return Response()


assert_type(app.add_route("POST", "/a", async_hook, cross_site=CrossSite.ALLOW), Route)
assert_type(app.add_route("POST", "/s", sync_hook, cross_site=CrossSite.ALLOW).cross_site, CrossSite)
app.add_view("/av", AView, cross_site=CrossSite.ALLOW)
app.add_view("/sv", SView, cross_site=CrossSite.ALLOW)

CrossSiteConfig(["https://admin.example"])  # type: ignore[call-arg]
CrossSiteConfig(trusted_origins=[1])  # type: ignore[list-item]
Application(cross_site=True)  # type: ignore[arg-type]
Application(cross_site=CrossSite.CHECK)  # type: ignore[arg-type]
app.post("/", cross_site="allow")  # type: ignore[arg-type]
app.post("/", cross_site=None)  # type: ignore[arg-type]
app.websocket("/ws", cross_site=CrossSite.ALLOW)  # type: ignore[call-arg]
