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


@pytest.mark.parametrize("method", ["", "A B", "A\rB", "GET\n", "A/B", "A:B", "A,B", "ß", "A\x00"])
def test_invalid_route_method(method):
    with pytest.raises(ValueError, match="invalid HTTP method"):
        web.Application().add_route(method, "/", lambda r: None)
    with pytest.raises(ValueError, match="invalid HTTP method"):
        web.RouteTableDef().route(method, "/")(lambda r: None)


def test_extension_registration():
    router = web.Router()
    token = "!#$%&'*+-.^_`|~0aZ"
    route = router.add_route(token, "/", lambda r: None)
    assert route.method == token.upper()
    with pytest.raises(ValueError, match="duplicate route"):
        router.add_route(token.upper(), "/", lambda r: None)
    assert type(router.add_route(HTTPMethod.GET, "/", lambda r: None).method) is str


@pytest.mark.parametrize("make_request", [make_mocked_sync_request, make_mocked_async_request])
def test_mocked_propfind(make_request):
    assert make_request("PROPFIND", "/dav").method == "PROPFIND"


@pytest.mark.parametrize("version", [client.HTTPVersion.HTTP_1_1, client.HTTPVersion.HTTP_2, client.HTTPVersion.HTTP_3])
@pytest.mark.parametrize("mode", [web.ExecutionMode.AUTO, web.ExecutionMode.THREADED])
def test_extension_protocols(serve, pki, version, mode):
    app = web.Application()
    routes = web.RouteTableDef()

    @routes.route("propfind", "/dav")
    @app.route("MKCOL", "/dav/{name}")
    @app.route("X-CUSTOM", "/custom")
    @app.route("*", "/any")
    def echo(request):
        return web.Response(text=request.method)

    assert routes.routes[0].method == "PROPFIND"
    app.add_routes(routes)
    cfg = client.ClientConfig(trust_env=False, tls=pki.client_tls(), http3=True, http_version=version)
    with serve(app, tls=pki.server_tls(), http3=True, mode=mode) as srv, client.SyncClient(config=cfg) as c:
        url = srv.url(host="localhost")
        assert c.request("PROPFIND", url + "/dav").text == "PROPFIND"
        assert c.request("MKCOL", url + "/dav/new").text == "MKCOL"
        assert c.request("PROPFIND", url + "/any").text == "PROPFIND"
        response = c.get(url + "/dav")
        assert (response.status_code, response.headers["allow"]) == (405, "PROPFIND")
        custom = c.request("X-CUSTOM", url + "/custom")
        if version == client.HTTPVersion.HTTP_1_1:
            assert custom.status_code == 400
        else:
            assert custom.text == "X-CUSTOM"


async def test_async_extension_routes():
    app = web.Application()

    class Dav(web.AsyncView):
        extra_methods = frozenset({"PROPFIND"})

        async def propfind(self):
            return web.Response(text=self.request.method)

        async def helper(self):
            raise AssertionError

    assert Dav.allowed_methods == {"PROPFIND"}
    app.add_view("/view", Dav)

    @app.route("PROPFIND", "/dav")
    async def echo(request):
        return web.Response(text=request.method)

    async with AsyncTestClient(app) as c:
        for path in ("/dav", "/view"):
            assert (await c.request("PROPFIND", path)).text == "PROPFIND"


@pytest.mark.parametrize("mode", [web.ExecutionMode.AUTO, web.ExecutionMode.THREADED])
def test_sync_extension_view(mode):
    class Dav(web.SyncView):
        extra_methods = frozenset({"PROPFIND"})

        def propfind(self):
            return web.Response(text=self.request.method)

    assert Dav.allowed_methods == {"PROPFIND"}
    app = web.Application()
    app.add_route("PROPFIND", "/dav", Dav)
    with SyncTestClient(SyncTestServer(app, mode=mode)) as c:
        assert c.request("PROPFIND", "/dav").text == "PROPFIND"


@pytest.mark.parametrize(
    "base,make_request", [(web.SyncView, make_mocked_sync_request), (web.AsyncView, make_mocked_async_request)]
)
async def test_view_explicit_extension(base, make_request):
    def sync_handler(self):
        return web.Response(text=self.request.method)

    async def async_handler(self):
        return sync_handler(self)

    class Custom(base):
        extra_methods = frozenset({"x-custom"})
        x_custom = sync_handler if base is web.SyncView else async_handler

    assert Custom.allowed_methods == {"X-CUSTOM"}
    view = Custom(make_request("X-CUSTOM", "/"))
    response = view.dispatch() if base is web.SyncView else await view.dispatch()
    assert response.text == "X-CUSTOM"


@pytest.mark.parametrize("method", ["BAD METHOD", "DISPATCH", "_HANDLER_NAME", "MISSING"])
def test_invalid_view_extension(method):
    with pytest.raises(ValueError, match="view method"):

        class Invalid(web.SyncView):
            extra_methods = frozenset({method})


@pytest.mark.parametrize("value", ["X-CUSTOM", b"X-CUSTOM", None, 42])
def test_invalid_extra_methods_collection(value):
    with pytest.raises(TypeError, match="frozenset or set of method names"):

        class Invalid(web.SyncView):
            extra_methods = value


@pytest.mark.parametrize(
    "base,make_request", [(web.SyncView, make_mocked_sync_request), (web.AsyncView, make_mocked_async_request)]
)
async def test_view_extension_boundaries(base, make_request):
    def sync_handler(self):
        return web.Response(text=self.request.method)

    async def async_handler(self):
        return sync_handler(self)

    class Custom(base):
        extra_methods = frozenset({"PROPFIND", "X-CUSTOM"})
        get = propfind = x_custom = helper = purge = sync_handler if base is web.SyncView else async_handler

    class Inherited(Custom):
        pass

    class Reset(Custom):
        extra_methods = frozenset()

    async def dispatch(cls, method):
        view = cls(make_request(method, "/"))
        return view.dispatch() if base is web.SyncView else await view.dispatch()

    for method in ("HELPER", "DISPATCH", "__INIT__", "X_CUSTOM", "propfind", "get", "PURGE"):
        with pytest.raises(web.HTTPMethodNotAllowed) as exc:
            await dispatch(Inherited, method)
        assert exc.value.allowed == {"GET", "PROPFIND", "X-CUSTOM"}

    assert (await dispatch(Inherited, "PROPFIND")).text == "PROPFIND"
    assert Reset.allowed_methods == {"GET"}
    with pytest.raises(web.HTTPMethodNotAllowed):
        await dispatch(Reset, "PROPFIND")


def test_purge_helper_is_private():
    class Maintenance(web.SyncView):
        def post(self):
            return web.Response()

        def purge(self):
            return web.Response(text="helper")

    app = web.Application()
    app.add_view("/", Maintenance)
    with SyncTestClient(app) as c:
        response = c.request("PURGE", "/")
        assert response.status_code == 405
        assert response.headers["Allow"] == "POST"
