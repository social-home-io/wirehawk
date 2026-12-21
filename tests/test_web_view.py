"""Class-based views (AsyncView and SyncView): per-request instances, method dispatch, 405/Allow,
the dispatch hook, registration checks; async views on the loop, sync views on worker threads
in the AUTO and THREADED execution modes."""

from __future__ import annotations

import functools
import inspect
from typing import Any, ClassVar

import pytest
from test_cov_web_websocket import _h2_connect
from wirehawk.client import ClientConfig, HTTPVersion, SyncClient
from wirehawk.web import (
    Application,
    AsyncRequest,
    AsyncView,
    ExecutionMode,
    HTTPForbidden,
    Response,
    RouteTableDef,
    StreamResponse,
    SyncRequest,
    SyncView,
    json_response,
)
from wirehawk.web.middleware import AsyncHandler, SyncHandler

CFG = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_1_1)

#: (sync views?, execution mode): async views need AUTO; sync views run in both modes.
FLAVORS = pytest.mark.parametrize(
    ("sync", "mode"),
    [(False, ExecutionMode.AUTO), (True, ExecutionMode.AUTO), (True, ExecutionMode.THREADED)],
    ids=["async", "sync-auto", "sync-threaded"],
)


class DomainError(Exception):
    pass


# ------------------------------------------------------------------ async views
class Item(AsyncView):
    instances: ClassVar[list[object]] = []

    async def get(self) -> Response:
        Item.instances.append(self)
        return Response(text=f"get {self.request.match_info['id']}")

    async def post(self) -> Response:
        return Response(text=f"post {(await self.request.read()).decode()}")

    async def delete(self) -> Response:
        return Response(status=204)


class Base(AsyncView):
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


# ------------------------------------------------------------------ the same as sync views
class SyncItem(SyncView):
    def get(self) -> Response:
        Item.instances.append(self)
        return Response(text=f"get {self.request.match_info['id']}")

    def post(self) -> Response:
        return Response(text=f"post {self.request.read().decode()}")

    def delete(self) -> Response:
        return Response(status=204)


class SyncBase(SyncView):
    def dispatch(self) -> StreamResponse | None:
        try:
            return super().dispatch()
        except DomainError as exc:
            return json_response({"error": str(exc)}, status=409)


class SyncFailing(SyncBase):
    def get(self) -> Response:
        raise DomainError("taken")

    def post(self) -> Response:
        raise HTTPForbidden(text="no")

    def put(self) -> Response:
        raise RuntimeError("bug")


def text_view(sync: bool, **texts: str) -> type[AsyncView] | type[SyncView]:
    """A view answering ``texts[method]`` for each given method name."""

    def make(text: str) -> Any:
        if sync:

            def handler(self: SyncView) -> Response:
                return Response(text=text)

            return handler

        async def ahandler(self: AsyncView) -> Response:
            return Response(text=text)

        return ahandler

    base: type[AsyncView] | type[SyncView] = SyncView if sync else AsyncView
    attrs = {name: make(text) for name, text in texts.items()}
    return type("V", (base,), attrs)


# ------------------------------------------------------------------ tests
@FLAVORS
def test_dispatch_by_method_and_one_instance_per_request(serve, sync, mode):
    view = SyncItem if sync else Item
    app = Application()
    route = app.add_view("/items/{id}", view, name="item")
    assert (route.method, route.handler, route.is_async) == ("*", view, not sync)
    assert app.url_for("item", id="7") == "/items/7"
    Item.instances.clear()
    with serve(app, mode=mode) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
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
    assert view.allowed_methods == frozenset({"GET", "POST", "DELETE"})


@FLAVORS
def test_head_method_wins_over_get(serve, sync, mode):
    view = text_view(sync, get="get", head="")
    app = Application()
    app.router.add_view("/", view)
    with serve(app, mode=mode) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        assert c.head("/").headers["content-length"] == "0"  # head(), not get() (3 bytes)
        assert c.get("/").text == "get"
        assert c.request("PUT", "/").headers["allow"] == "GET, HEAD"


@FLAVORS
@pytest.mark.parametrize("middleware", [False, True], ids=["plain", "middleware"])
def test_dispatch_override_maps_exceptions(serve, sync, mode, middleware):
    seen: list[object] = []
    view = SyncFailing if sync else Failing

    async def amw(request: AsyncRequest, handler: AsyncHandler) -> StreamResponse:
        seen.append(request.match_info.route.handler if request.match_info.route else None)
        response = await handler(request)
        response.headers["x-mw"] = "1"
        return response

    def smw(request: SyncRequest, handler: SyncHandler) -> StreamResponse:
        seen.append(request.match_info.route.handler if request.match_info.route else None)
        response = handler(request)
        response.headers["x-mw"] = "1"
        return response

    mw = smw if mode is ExecutionMode.THREADED else amw
    app = Application(middlewares=[mw] if middleware else [])
    app.add_view("/f", view)
    with serve(app, mode=mode) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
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
    assert seen == ([view] * 5 if middleware else [])


@FLAVORS
def test_view_works_with_route_decorators_and_tables(serve, sync, mode):
    app = Application()
    routes = RouteTableDef()
    a, b, c_ = text_view(sync, get="a"), text_view(sync, post="b"), text_view(sync, get="c")
    assert app.view("/a", name="a")(a) is a  # decorators return the class unchanged
    assert routes.view("/b")(b) is b
    assert app.get("/c")(c_) is c_  # a GET-only route: the router answers other methods
    app.add_routes(routes)
    with serve(app, mode=mode) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        assert c.get("/a").text == "a"
        assert c.post("/b").text == "b"
        assert c.get("/b").status_code == 405
        assert c.get("/c").text == "c"
        assert c.post("/c").status_code == 405


@FLAVORS
def test_websocket_view_over_http1_and_extended_connect(serve, sync, mode):
    seen: list[tuple[str, bool]] = []

    class WS(AsyncView):
        async def get(self) -> None:
            seen.append((self.request.method, self.request.is_websocket))
            ws = await self.request.websocket()
            await ws.send_text("hi")
            await ws.close()

    class SyncWS(SyncView):
        def get(self) -> None:
            seen.append((self.request.method, self.request.is_websocket))
            ws = self.request.websocket()
            ws.send_text("hi")
            ws.close()

    app = Application()
    app.add_view("/h2ws", SyncWS if sync else WS)
    with serve(app, mode=mode) as srv:
        with SyncClient(config=CFG) as c, c.websocket(srv.url().replace("http", "ws") + "/h2ws") as ws:
            assert ws.receive_text() == "hi"
        headers, data = _h2_connect(srv.server.addresses[0].port, "websocket")
        assert headers[0] == 0x88  # :status 200
        assert data == b"\x81\x02hi"
        _, data = _h2_connect(srv.server.addresses[0].port, "chat")  # not a WebSocket: no get()
        assert data == b"405: Method Not Allowed"
    assert seen == [("GET", True), ("CONNECT", True)]


@pytest.mark.parametrize("sync", [False, True], ids=["async", "sync"])
def test_registration_errors(sync):
    base: type[AsyncView] | type[SyncView] = SyncView if sync else AsyncView
    app = Application()

    with pytest.raises(TypeError, match="implements no HTTP method"):
        app.add_view("/e", type("Empty", (base,), {}))
    with pytest.raises(TypeError, match="implements no HTTP method"):
        app.add_view("/e", base)

    if sync:

        class Custom(SyncView):  # an own dispatch() needs no method handlers
            def dispatch(self) -> Response:
                return Response(text=self.request.method)

    else:

        class Custom(AsyncView):  # type: ignore[no-redef]
            async def dispatch(self) -> Response:
                return Response(text=self.request.method)

    app.add_view("/custom", Custom)
    app.post("/custom-post")(Custom)

    only_get = text_view(sync, get="")
    with pytest.raises(ValueError, match=r"V does not implement POST"):
        app.post("/p")(only_get)
    app.head("/h")(only_get)  # HEAD is served by get()
    app.websocket("/ws")(only_get)  # GET + CONNECT (extended CONNECT is served by get())

    class NotAView:
        def get(self) -> Response:
            return Response()

    with pytest.raises(TypeError, match=r"views subclass AsyncView or SyncView"):
        app.view("/n")(NotAView)  # type: ignore[type-var]
    with pytest.raises(TypeError, match=r"views subclass AsyncView or SyncView"):
        app.add_view("/n", NotAView)  # type: ignore[arg-type]


def test_handler_kinds_cannot_be_mixed():
    with pytest.raises(TypeError, match=r"Sync\.get\(\) must be an async def \(subclass SyncView"):

        class Sync(AsyncView):
            def get(self) -> Response:
                return Response()

    with pytest.raises(TypeError, match=r"Mixed\.post\(\) must be an async def"):

        class Mixed(AsyncView):
            async def get(self) -> Response:
                return Response()

            def post(self) -> Response:
                return Response()

    with pytest.raises(TypeError, match=r"Async\.get\(\) must be a plain def \(subclass AsyncView"):

        class Async(SyncView):
            async def get(self) -> Response:
                return Response()

    with pytest.raises(TypeError, match=r"SyncMixed\.post\(\) must be a plain def"):

        class SyncMixed(SyncView):
            def get(self) -> Response:
                return Response()

            async def post(self) -> Response:
                return Response()

    with pytest.raises(TypeError, match="an AsyncView or a SyncView, not both"):

        class Both(AsyncView, SyncView):  # type: ignore[misc]
            pass


def test_dispatch_and_reserved_names_are_checked_when_the_class_is_defined():
    with pytest.raises(TypeError, match=r"SyncDispatch\.dispatch\(\) must be an async def"):

        class SyncDispatch(AsyncView):
            def dispatch(self) -> None:  # type: ignore[override]
                pass

    with pytest.raises(TypeError, match=r"AsyncDispatch\.dispatch\(\) must be a plain def"):

        class AsyncDispatch(SyncView):
            async def dispatch(self) -> None:  # type: ignore[override]
                pass

    for base, kind in ((AsyncView, "an async def"), (SyncView, "a plain def")):
        with pytest.raises(TypeError, match=rf"Opts\.options is reserved for the OPTIONS handler \({kind} options"):
            type("Opts", (base,), {"options": {"a": 1}})


def test_async_view_rejected_in_threaded_mode(serve):
    app = Application()
    app.add_view("/", Item)
    with pytest.raises(TypeError, match=r"threaded mode needs plain \(non-async\) handlers; async: \* /"):
        with serve(app, mode=ExecutionMode.THREADED):
            pass


class FakeRequest:
    method = "GET"
    is_websocket = False


async def test_dispatch_can_be_called_directly():
    """A view is awaitable (aiohttp style) and dispatch() is public: both run the method handler."""

    class V(AsyncView):
        async def get(self) -> Response:
            return Response(text="ok")

    request = FakeRequest()
    view = V(request)  # type: ignore[arg-type]
    assert view.request is request
    assert (await view).text == "ok"  # type: ignore[union-attr]
    assert (await V(request).dispatch()).text == "ok"  # type: ignore[arg-type, union-attr]


def test_sync_dispatch_can_be_called_directly():
    class V(SyncView):
        def get(self) -> Response:
            return Response(text="ok")

    request = FakeRequest()
    view = V(request)  # type: ignore[arg-type]
    assert view.request is request
    assert view.dispatch().text == "ok"  # type: ignore[union-attr]


@FLAVORS
@pytest.mark.parametrize("path", ["/x", "/x/{id}"], ids=["static", "dynamic"])
def test_method_route_beside_a_view_wins_on_static_and_dynamic_paths(serve, sync, mode, path):
    async def apost(request: AsyncRequest) -> Response:
        return Response(text="fn")

    def spost(request: SyncRequest) -> Response:
        return Response(text="fn")

    app = Application()
    app.add_view(path, text_view(sync, get="view"))
    app.post(path)(spost if mode is ExecutionMode.THREADED else apost)
    url = path.replace("{id}", "1")
    with serve(app, mode=mode) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        assert c.get(url).text == "view"
        assert c.post(url).text == "fn"
        assert c.head(url).status_code == 200  # the view's get()
        r = c.put(url)  # the view's 405 also lists the method routes beside it
        assert (r.status_code, r.headers["allow"]) == (405, "GET, POST")


@FLAVORS
@pytest.mark.parametrize("path", ["/x", "/x/{id}"], ids=["static", "dynamic"])
def test_head_goes_to_a_get_route_beside_a_view_without_get(serve, sync, mode, path):
    async def aget(request: AsyncRequest) -> Response:
        return Response(text="fn-get")

    def sget(request: SyncRequest) -> Response:
        return Response(text="fn-get")

    app = Application()
    app.add_view(path, text_view(sync, post="view"))
    app.get(path)(sget if mode is ExecutionMode.THREADED else aget)
    url = path.replace("{id}", "1")
    with serve(app, mode=mode) as srv, SyncClient(config=CFG, base_url=srv.url()) as c:
        r = c.head(url)  # exact method, then GET for HEAD, then the view
        assert (r.status_code, r.headers["content-length"]) == (200, "6")
        assert c.get(url).text == "fn-get"
        assert c.post(url).text == "view"
        r = c.delete(url)
        assert (r.status_code, r.headers["allow"]) == (405, "GET, POST")


async def test_decorated_coroutine_handlers_need_markcoroutinefunction():
    def logged(fn: Any) -> Any:
        @functools.wraps(fn)
        def wrapper(self: AsyncView) -> Any:
            return fn(self)  # returns the coroutine

        return wrapper

    with pytest.raises(TypeError, match=r"inspect\.markcoroutinefunction"):

        class Unmarked(AsyncView):
            @logged
            async def get(self) -> Response:
                return Response(text="ok")

    class Marked(AsyncView):
        @inspect.markcoroutinefunction
        @logged
        async def get(self) -> Response:
            return Response(text="ok")

    assert Marked.allowed_methods == {"GET"}
    assert (await Marked(FakeRequest())).text == "ok"  # type: ignore[arg-type, union-attr]
