"""HTTPMethod is a str subtype in every public import location."""

import wirehawk
from wirehawk import client, web
from wirehawk.testing import MockRouter, make_mocked_async_request, make_mocked_sync_request


def sync_methods(c: client.SyncClient, app: web.Application, mock: MockRouter) -> None:
    def handler(request: web.SyncRequest) -> web.Response:
        return web.Response(text=request.method)

    app.add_route(web.HTTPMethod.GET, "/", handler)
    mock.add(client.HTTPMethod.GET, "/")
    make_mocked_sync_request(wirehawk.HTTPMethod.GET, "/")
    c.build_request(client.HTTPMethod.GET, "/")
    c.request(wirehawk.HTTPMethod.GET, "/")
    with c.stream(client.HTTPMethod.GET, "/"):
        pass


async def async_methods(c: client.AsyncClient, app: web.Application) -> None:
    @app.route(web.HTTPMethod.POST, "/")
    async def handler(request: web.AsyncRequest) -> web.Response:
        return web.Response(text=request.method)

    make_mocked_async_request(wirehawk.HTTPMethod.POST, "/")
    c.build_request(client.HTTPMethod.POST, "/")
    await c.request(wirehawk.HTTPMethod.POST, "/")
    async with c.stream(client.HTTPMethod.POST, "/"):
        pass
