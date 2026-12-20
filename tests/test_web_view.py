"""Class-based views: per-request instances, method dispatch, 405/Allow, the dispatch hook, registration."""

from __future__ import annotations

from typing import ClassVar

import pytest
from test_cov_web_websocket import _h2_connect
from wirehawk.client import Client, ClientConfig, HTTPVersion
from wirehawk.web import (
    Application,
    ExecutionMode,
    HTTPForbidden,
    Request,
    Response,
    RouteTableDef,
    StreamResponse,
    View,
    json_response,
)
from wirehawk.web.middleware import AsyncHandler

CFG = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_1_1)


class Item(View):
    instances: ClassVar[list[View]] = []

    async def get(self) -> Response:
        Item.instances.append(self)
        return Response(text=f"get {self.request.match_info['id']}")

    async def post(self) -> Response:
        return Response(text=f"post {(await self.request.read()).decode()}")

    async def delete(self) -> Response:
        return Response(status=204)


class DomainError(Exception):
    pass


class Base(View):
    """A project base view mapping domain errors in one place (socialhome's BaseView pattern)."""

    async def dispatch(self) -> StreamResponse | None:
        try:
            return await super().dispatch()
        except DomainError as exc:
            return json_response({"error": str(exc)}, status=409)


class Failing(Base):
    async def get(self) -> Response:
        raise DomainError("taken")

    async def post(self) -> Response:
        raise HTTPForbidden(text="no")

    async def put(self) -> Response:
        raise RuntimeError("bug")


def test_dispatch_by_method_and_one_instance_per_request(serve):
    app = Application()
    route = app.add_view("/items/{id}", Item, name="item")
    assert (route.method, route.handler, route.is_async) == ("*", Item, True)
    assert app.url_for("item", id="7") == "/items/7"
    Item.instances.clear()
    with serve(app) as srv, Client(config=CFG, base_url=srv.url()) as c:
        assert c.get("/items/7").text == "get 7"
        assert c.get("/items/8").text == "get 8"
        assert c.post("/items/1", content=b"body").text == "post body"
        assert c.delete("/items/1").status_code == 204
        r = c.head("/items/7")  # HEAD falls back to get(), body dropped
        assert (r.status_code, r.content, r.headers["content-length"]) == (200, b"", "5")
        for method in ("PUT", "PATCH", "OPTIONS", "TRACE"):
            r = c.request(method, "/items/1")
            assert r.status_code == 405, method
            assert r.headers["allow"] == "DELETE, GET, POST"
    assert len({id(v) for v in Item.instances}) == len(Item.instances) == 3  # GET, GET, HEAD
    assert Item.allowed_methods == frozenset({"GET", "POST", "DELETE"})


def test_head_method_wins_over_get(serve):
    class V(View):
        async def get(self) -> Response:
            return Response(text="get")

        async def head(self) -> Response:
            return Response(headers={"x-head": "1"})

    app = Application()
    app.router.add_view("/", V)
    with serve(app) as srv, Client(config=CFG, base_url=srv.url()) as c:
        assert c.head("/").headers["x-head"] == "1"
        assert c.get("/").text == "get"
        assert c.request("PUT", "/").headers["allow"] == "GET, HEAD"


@pytest.mark.parametrize("middleware", [False, True], ids=["plain", "middleware"])
def test_dispatch_override_maps_exceptions(serve, middleware):
    seen: list[object] = []

    async def mw(request: Request, handler: AsyncHandler) -> StreamResponse:
        seen.append(request.match_info.route.handler if request.match_info.route else None)
        response = await handler(request)
        response.headers["x-mw"] = "1"
        return response

    app = Application(middlewares=[mw] if middleware else [])
    app.add_view("/f", Failing)
    with serve(app) as srv, Client(config=CFG, base_url=srv.url()) as c:
        r = c.get("/f")
        assert (r.status_code, r.json()) == (409, {"error": "taken"})
        r = c.post("/f")  # HTTP exceptions pass through the hook unchanged
        assert (r.status_code, r.text) == (403, "no")
        assert c.put("/f").status_code == 500
        r = c.delete("/f")  # the 405 is raised in dispatch() too
        assert (r.status_code, r.headers["allow"]) == (405, "GET, POST, PUT")
        if middleware:
            assert r.headers.get("x-mw") is None  # the 405 is an exception through the middleware
            assert c.get("/f").headers["x-mw"] == "1"
    assert seen == ([Failing] * 5 if middleware else [])


def test_view_works_with_route_decorators_and_tables(serve):
    app = Application()
    routes = RouteTableDef()

    @app.view("/a", name="a")
    class A(View):
        async def get(self) -> Response:
            return Response(text="a")

    @routes.view("/b")
    class B(View):
        async def post(self) -> Response:
            return Response(text="b")

    @app.get("/c")
    class C(View):  # a GET-only route: the router answers other methods
        async def get(self) -> Response:
            return Response(text="c")

    app.add_routes(routes)
    assert app.view("/d")(A) is A  # decorators return the class unchanged
    with serve(app) as srv, Client(config=CFG, base_url=srv.url()) as c:
        assert c.get("/a").text == "a"
        assert c.post("/b").text == "b"
        assert c.get("/b").status_code == 405
        assert c.get("/c").text == "c"
        assert c.post("/c").status_code == 405


def test_websocket_view_over_http1_and_extended_connect(serve):
    seen: list[tuple[str, bool]] = []

    class WS(View):
        async def get(self) -> None:
            seen.append((self.request.method, self.request.is_websocket))
            ws = await self.request.websocket()
            await ws.send_text("hi")
            await ws.close()

    app = Application()
    app.add_view("/h2ws", WS)
    with serve(app) as srv:
        with Client(config=CFG) as c, c.websocket(srv.url().replace("http", "ws") + "/h2ws") as ws:
            assert ws.receive_text() == "hi"
        headers, data = _h2_connect(srv.server.addresses[0].port, "websocket")
        assert headers[0] == 0x88  # :status 200
        assert data == b"\x81\x02hi"
        _, data = _h2_connect(srv.server.addresses[0].port, "chat")  # not a WebSocket: no get()
        assert data == b"405: Method Not Allowed"
    assert seen == [("GET", True), ("CONNECT", True)]


def test_registration_errors():
    app = Application()

    class Empty(View):
        pass

    with pytest.raises(TypeError, match="implements no HTTP method"):
        app.add_view("/e", Empty)
    with pytest.raises(TypeError, match="implements no HTTP method"):
        app.add_view("/e", View)

    class Custom(View):  # an own dispatch() needs no method handlers
        async def dispatch(self) -> Response:
            return Response(text=self.request.method)

    app.add_view("/custom", Custom)
    app.post("/custom-post")(Custom)

    class OnlyGet(View):
        async def get(self) -> Response:
            return Response()

    with pytest.raises(ValueError, match=r"OnlyGet does not implement POST"):
        app.post("/p")(OnlyGet)
    app.head("/h")(OnlyGet)  # HEAD is served by get()
    app.websocket("/ws")(OnlyGet)  # GET + CONNECT (extended CONNECT is served by get())

    class NotAView:
        async def get(self) -> Response:
            return Response()

    with pytest.raises(TypeError, match=r"views subclass wirehawk\.web\.View"):
        app.view("/n")(NotAView)  # type: ignore[type-var]
    with pytest.raises(TypeError, match=r"views subclass wirehawk\.web\.View"):
        app.add_view("/n", NotAView)  # type: ignore[arg-type]


def test_view_methods_must_be_async():
    with pytest.raises(TypeError, match=r"Sync\.get\(\) must be an async def"):

        class Sync(View):
            def get(self) -> Response:
                return Response()


def test_view_rejected_in_threaded_mode(serve):
    app = Application()
    app.add_view("/", Item)
    with pytest.raises(TypeError, match=r"threaded mode needs plain \(non-async\) handlers; async: \* /"):
        with serve(app, mode=ExecutionMode.THREADED):
            pass


async def test_dispatch_can_be_called_directly():
    """A view is awaitable (aiohttp style) and dispatch() is public: both run the method handler."""

    class Fake:
        method = "GET"
        is_websocket = False

    class V(View):
        async def get(self) -> Response:
            return Response(text="ok")

    request = Fake()
    view = V(request)  # type: ignore[arg-type]
    assert view.request is request
    assert (await view).text == "ok"  # type: ignore[union-attr]
    assert (await V(request).dispatch()).text == "ok"  # type: ignore[arg-type, union-attr]


def test_dispatch_and_reserved_names_are_checked_when_the_class_is_defined():
    with pytest.raises(TypeError, match=r"SyncDispatch\.dispatch\(\) must be an async def"):

        class SyncDispatch(View):
            def dispatch(self) -> None:  # type: ignore[override]
                pass

    with pytest.raises(TypeError, match=r"Opts\.options is reserved for the OPTIONS handler"):

        class Opts(View):
            options = {"a": 1}  # noqa: RUF012


@pytest.mark.parametrize("path", ["/x", "/x/{id}"], ids=["static", "dynamic"])
def test_method_route_beside_a_view_wins_on_static_and_dynamic_paths(serve, path):
    class V(View):
        async def get(self) -> Response:
            return Response(text="view")

    async def post(request: Request) -> Response:
        return Response(text="fn")

    app = Application()
    app.add_view(path, V)
    app.post(path)(post)
    url = path.replace("{id}", "1")
    with serve(app) as srv, Client(config=CFG, base_url=srv.url()) as c:
        assert c.get(url).text == "view"
        assert c.post(url).text == "fn"
        assert c.head(url).status_code == 200  # the view's get()
        assert c.put(url).status_code == 405
