"""Typing of ``plain_http`` on applications and routes, in both forms."""

from __future__ import annotations

from ipaddress import IPv4Network, IPv6Network
from typing import assert_type

from wirehawk.web import (
    Application,
    AsyncRequest,
    AsyncView,
    NetworkList,
    PlainHTTP,
    RefusalReason,
    Response,
    Route,
    RouteTableDef,
    ServerConfig,
    SyncRequest,
    SyncView,
)

app = Application(plain_http=PlainHTTP.REDIRECT, config=ServerConfig(https_port=8443))
assert_type(app.plain_http, PlainHTTP | NetworkList | tuple[IPv4Network | IPv6Network, ...])
assert_type(app.config.https_port, int | None)
Application(plain_http=NetworkList())
Application(plain_http=["10.0.0.0/8", IPv6Network("fd00::/8")])
routes = RouteTableDef(plain_http=PlainHTTP.ALLOW)
reason: RefusalReason = RefusalReason.PLAIN_HTTP


@app.get("/async", plain_http=PlainHTTP.ALLOW)
async def async_handler(request: AsyncRequest) -> Response:
    return Response()


@routes.get("/sync", plain_http=["10.0.0.0/8"])
def sync_handler(request: SyncRequest) -> Response:
    return Response()


@app.websocket("/ws", plain_http=NetworkList())
async def async_socket(request: AsyncRequest) -> None: ...


@app.websocket("/ws-sync", plain_http=None)
def sync_socket(request: SyncRequest) -> None: ...


class AView(AsyncView):
    async def get(self) -> Response:
        return Response()


class SView(SyncView):
    def get(self) -> Response:
        return Response()


assert_type(app.add_route("GET", "/a", async_handler, plain_http=PlainHTTP.ALLOW), Route)
assert_type(app.add_route("GET", "/s", sync_handler, plain_http=None), Route)
app.add_view("/av", AView, plain_http=PlainHTTP.REDIRECT)
app.add_view("/sv", SView, plain_http=PlainHTTP.REDIRECT)
app.add_static("/files", ".", plain_http=PlainHTTP.ALLOW)

Application(plain_http=None)  # type: ignore[arg-type]
Application(plain_http=True)  # type: ignore[arg-type]
app.get("/", plain_http=1)  # type: ignore[arg-type]
ServerConfig(https_port="443")  # type: ignore[arg-type]
