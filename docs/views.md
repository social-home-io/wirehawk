# Class-based views

## Async views

Class-based views get one instance per request (`self.request`) and are
dispatched by method name; other methods answer `405` with an `Allow` header.
`HEAD` (and a WebSocket extended CONNECT) is served by `get` unless the view
defines `head` (`connect`). Override the public `dispatch()` to wrap every
handler of a view family, e.g. to map domain errors to responses in one place:

```python
from wirehawk.web import Response, StreamResponse, AsyncView, json_response


class BaseView(AsyncView):
    async def dispatch(self) -> StreamResponse | None:
        try:
            return await super().dispatch()  # runs get(), post(), ... or raises 405
        except LookupError:
            return json_response({"error": "not found"}, status=404)


class Item(BaseView):
    async def get(self) -> StreamResponse:
        return json_response(items[self.request.match_info["id"]])

    async def delete(self) -> StreamResponse:
        del items[self.request.match_info["id"]]
        return Response(status=204)


app.add_view("/items/{id}", Item, name="item")  # also: app.router.add_view, @app.view("/items/{id}")
```

## Blocking views

`SyncView` is the same with plain `def` handlers and a blocking
`self.request` (`SyncRequest`); it runs on the worker threads like plain
function handlers, in both execution modes:

```python
from wirehawk.web import SyncView


class Report(SyncView):
    def dispatch(self) -> StreamResponse | None:
        try:
            return super().dispatch()
        except LookupError:
            return json_response({"error": "not found"}, status=404)

    def post(self) -> StreamResponse:
        return json_response({"bytes": len(self.request.read())})


app.add_view("/report", Report)
```

`View` is the common base of `AsyncView` and `SyncView` (`self.request`,
`allowed_methods`); annotate either kind with `type[View]`, as
`app.add_view()` does. Subclass one of the two forms: subclassing or
instantiating `View` itself is a `TypeError`.

A class cannot mix the two kinds: a plain `def get` (or `def dispatch`) in a
`AsyncView`, or an `async def` in a `SyncView`, is a `TypeError` when the class is
defined (a decorator wrapping an `async def` handler in a plain function
must mark the wrapper with `inspect.markcoroutinefunction`). `AsyncView` needs
the `AUTO` execution mode (`THREADED` refuses it at start). The method names
are reserved for handlers, and `allowed_methods` is computed when the class
is defined.

## Extension methods

`AsyncView` and `SyncView` automatically recognize handlers for `GET`, `HEAD`,
`POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS`, `CONNECT` and `TRACE`. Declare every
other method in `extra_methods`, including WebDAV methods. This keeps helpers
such as `purge()` out of dispatch and the `Allow` header.

```python
from wirehawk.web import Response, SyncView


class CollectionView(SyncView):
    extra_methods = frozenset({"PROPFIND", "MKCOL"})

    def propfind(self) -> Response:
        return Response(text=self.request.method)

    def mkcol(self) -> Response:
        return Response(status=201)
```

Use the same declaration with `async def` handlers on an `AsyncView`.
`extra_methods` accepts a collection of method names, such as a set or
frozenset. Subclasses inherit the declaration and can clear it with
`extra_methods = frozenset()`. The class computes `allowed_methods` when
it is defined.

Handler names are lowercase with hyphens replaced by underscores. For example,
`X-CUSTOM` uses `x_custom` and only matches the exact token `X-CUSTOM`. Each
declared method needs a corresponding handler when the class is defined.
Use a function route for tokens that cannot map to a public Python identifier
or would conflict with `dispatch`.

## Route precedence

Routes on one path (static, or the same `{param}` pattern) resolve in this
order: the request method, then GET for HEAD, then `*` (a view or
`@app.view` handler). So `app.post(path)(fn)` beside `add_view(path, V)`
serves POST, a GET function route serves HEAD before the view, and the
view's `405` lists the routes beside it in `Allow`. Different patterns
are still tried in registration order. Behaviour change: on dynamic
paths, a method route now beats a `*` route of the same pattern
registered before it, HEAD goes to GET before `*` (on static paths too),
and an explicit HEAD route beats GET even when registered after it.
Middlewares see view routes like any other
(`request.match_info.route.handler` is the class). Registering a class that
is not an `AsyncView` or `SyncView` fails at registration, as does a view under a
method it does not implement (`app.post(path)(ViewWithoutPost)`).
