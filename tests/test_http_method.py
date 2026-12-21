"""Standard HTTPMethod members work wherever wirehawk accepts a method string."""

from http import HTTPMethod

import pytest
import wirehawk
from wirehawk import client, web
from wirehawk.testing import (
    AsyncTestClient,
    AsyncTestServer,
    MockRouter,
    SyncTestClient,
    SyncTestServer,
    make_mocked_async_request,
    make_mocked_sync_request,
)


def test_method_exports():
    for module in (wirehawk, client, web):
        assert module.HTTPMethod is HTTPMethod
        assert "HTTPMethod" in module.__all__


@pytest.mark.parametrize("mode", [web.ExecutionMode.AUTO, web.ExecutionMode.THREADED])
def test_sync_methods(mode):
    app = web.Application()

    def echo(request):
        return web.Response(text=request.method)

    app.add_route("*", "/dav", echo)
    route = app.add_route(HTTPMethod.GET, "/", echo)
    assert app.router.resolve(HTTPMethod.HEAD, "/").route is route
    with SyncTestClient(SyncTestServer(app, mode=mode)) as c:
        assert c.request(HTTPMethod.GET, "/").text == "GET"
        assert c.request("PROPFIND", "/dav").text == "PROPFIND"
        with c.stream(HTTPMethod.GET, "/") as response:
            assert response.read() == b"GET"
        request = c.build_request(HTTPMethod.GET, "/")
        assert type(request.method) is str
        # Bypass Request's uppercasing to pass a str subclass to the native binding.
        request.method = HTTPMethod.GET
        assert c.send(request).text == "GET"


@pytest.mark.parametrize("mode", [web.ExecutionMode.AUTO, web.ExecutionMode.THREADED])
async def test_async_custom_method(mode):
    app = web.Application()

    def echo(request):
        return web.Response(text=request.method)

    app.add_route("*", "/dav", echo)
    async with AsyncTestClient(AsyncTestServer(app, mode=mode)) as c:
        assert (await c.request("PROPFIND", "/dav")).text == "PROPFIND"


async def test_async_methods():
    app = web.Application()
    routes = web.RouteTableDef()

    @app.route(HTTPMethod.PUT, "/")
    @routes.route(HTTPMethod.POST, "/")
    async def echo(request):
        return web.Response(text=request.method)

    app.add_routes(routes)
    async with AsyncTestClient(app) as c:
        assert (await c.request(HTTPMethod.PUT, "/")).text == "PUT"
        async with c.stream(HTTPMethod.POST, "/") as response:
            assert await response.read() == b"POST"
        request = c.build_request(HTTPMethod.POST, "/")
        request.method = HTTPMethod.POST
        assert (await c.send(request)).text == "POST"


@pytest.mark.parametrize("make_request", [make_mocked_sync_request, make_mocked_async_request])
def test_mocked_method(make_request):
    request = make_request(HTTPMethod.GET, "/")
    assert type(request.method) is str
    assert '"GET / HTTP/1.1"' in web.format_access_log(request, web.Response(), 0)


async def test_module_helpers_and_mock_routes():
    url = "https://example.org/"
    with MockRouter() as mock:
        mock.add(HTTPMethod.GET, url, text="ok")
        mock.add("PROPFIND", url, text="dav")
        assert wirehawk.request(HTTPMethod.GET, url).text == "ok"
        assert (await wirehawk.arequest("PROPFIND", url)).text == "dav"
        with wirehawk.stream("PROPFIND", url) as response:
            assert response.read() == b"dav"
        async with wirehawk.astream(HTTPMethod.GET, url) as response:
            assert await response.read() == b"ok"


@pytest.mark.parametrize("method", list(HTTPMethod))
def test_method_normalization(method):
    request = client.Request(method, wirehawk.URL("https://example.org/"))
    route = web.Route(method, "/", lambda request: web.Response())
    assert request.method == route.method == method.value
    assert type(request.method) is type(route.method) is str


def test_view_methods():
    class Items(web.SyncView):
        def get(self):
            return web.Response()

    assert HTTPMethod.GET in Items.allowed_methods
    app = web.Application()
    app.add_route(HTTPMethod.GET, "/", Items)
    with pytest.raises(ValueError, match="does not implement POST"):
        app.add_route(HTTPMethod.POST, "/", Items)
    error = web.HTTPMethodNotAllowed(HTTPMethod.PUT, [HTTPMethod.POST, HTTPMethod.GET])
    assert error.headers["Allow"] == "GET, POST"
    assert type(error.method) is str
    assert all(type(method) is str for method in error.allowed)


def test_route_def_normalizes_before_registration():
    routes = web.RouteTableDef()

    @routes.route(HTTPMethod.POST, "/")
    @routes.route("get", "/")
    def handler(request):
        return web.Response()

    assert [route.method for route in routes] == ["GET", "POST"]
    assert all(type(route.method) is str for route in routes)


def test_method_not_allowed_normalizes_case():
    error = web.HTTPMethodNotAllowed("get", ["post", "Post", HTTPMethod.PUT])
    assert error.method == "GET"
    assert error.allowed == {"POST", "PUT"}
    assert error.headers["Allow"] == "POST, PUT"
