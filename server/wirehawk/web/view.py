"""Class-based views: one instance per request, dispatched by HTTP method."""

from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable, Generator
from typing import TYPE_CHECKING, Any, ClassVar, cast

from ._fields import is_token
from .exceptions import HTTPMethodNotAllowed

if TYPE_CHECKING:
    from .request import AsyncRequest, Request, SyncRequest
    from .response import StreamResponse

__all__ = ["AsyncView", "SyncView", "View"]

# Reserve known handler names only. Automatically dispatching every public
# function would expose unrelated helpers to arbitrary HTTP/2 and HTTP/3 methods.
_VIEW_METHODS = frozenset(
    [
        "GET",
        "HEAD",
        "POST",
        "PUT",
        "PATCH",
        "DELETE",
        "OPTIONS",
        "CONNECT",
        "TRACE",
        "COPY",
        "LOCK",
        "MKCOL",
        "MOVE",
        "PROPFIND",
        "PROPPATCH",
        "SEARCH",
        "UNLOCK",
        "BIND",
        "REBIND",
        "UNBIND",
        "ACL",
        "REPORT",
        "MKACTIVITY",
        "CHECKOUT",
        "MERGE",
        "M-SEARCH",
        "NOTIFY",
        "SUBSCRIBE",
        "UNSUBSCRIBE",
        "PURGE",
        "MKCALENDAR",
        "LINK",
        "UNLINK",
        "SOURCE",
        "QUERY",
    ]
)


def _handler_attribute(method: str) -> str:
    return method.lower().replace("-", "_")


class View:
    """The common base of :class:`AsyncView` and :class:`SyncView`: method discovery and selection.

    It holds :attr:`request` and :attr:`allowed_methods`; ``dispatch()`` and
    the method handlers are ``async def`` in an ``AsyncView`` and plain
    ``def`` in a ``SyncView``. Use ``View`` in annotations that accept
    either form (``type[View]``). Views subclass ``AsyncView`` or
    ``SyncView``: subclassing or instantiating ``View`` itself is a
    ``TypeError``.
    """

    __slots__ = ("request",)

    #: The request being served.
    request: Request

    #: Additional HTTP methods to discover by name (e.g. X-CUSTOM uses x_custom).
    extra_methods: ClassVar[frozenset[str]] = frozenset()
    #: The HTTP methods this class implements (upper case). Computed once, when
    #: the class is defined: method handlers assigned to the class later are ignored.
    allowed_methods: ClassVar[frozenset[str]] = frozenset()
    #: True for :class:`AsyncView` (``async def`` handlers), False for :class:`SyncView`.
    _async: ClassVar[bool]

    def __init__(self, request: Request) -> None:
        raise TypeError(
            "View is the common base of the two view forms; subclass AsyncView (async def handlers) "
            "or SyncView (def handlers)"
        )

    def __init_subclass__(cls, **kwargs: Any) -> None:
        super().__init_subclass__(**kwargs)
        if getattr(cls, "_async", None) is None:
            raise TypeError(
                f"{cls.__qualname__}: views subclass AsyncView (async def handlers) or SyncView (def handlers), "
                "not their common base View"
            )
        if len({base.__dict__["_async"] for base in cls.__mro__ if "_async" in base.__dict__}) > 1:
            raise TypeError(f"{cls.__qualname__}: a view is an AsyncView or a SyncView, not both")
        kind = "an async def" if cls._async else "a plain def"
        other = (
            "subclass SyncView for blocking handlers; mark a decorated coroutine handler"
            " with inspect.markcoroutinefunction"
            if cls._async
            else "subclass AsyncView for async handlers"
        )
        if inspect.iscoroutinefunction(cast("Any", cls).dispatch) is not cls._async:
            raise TypeError(f"{cls.__qualname__}.dispatch() must be {kind} ({other})")
        methods: set[str] = set()
        extra: set[str] = set()
        for token in cls.extra_methods:
            if not is_token(token):
                raise ValueError(f"invalid view method: {token!r}")
            extra.add(str.upper(token))
        for method in sorted(_VIEW_METHODS | extra):
            name = _handler_attribute(method)
            if not name.isidentifier() or name.startswith("_") or name == "dispatch":
                raise ValueError(f"invalid view method: {method!r}")
            attr = getattr(cls, name, None)
            if attr is None:
                if method in extra:
                    raise ValueError(f"missing handler for view method {method!r}: {name}")
                continue
            if not inspect.isfunction(attr):
                raise TypeError(f"{cls.__qualname__}.{name} is reserved for the {method} handler ({kind} {name}(self))")
            if inspect.iscoroutinefunction(attr) is not cls._async:
                raise TypeError(f"{cls.__qualname__}.{name}() must be {kind} ({other})")
            methods.add(method)
        cls.allowed_methods = frozenset(methods)

    @classmethod
    def _handler_name(cls, request: Request) -> str:
        """The attribute serving ``request``; raises :class:`HTTPMethodNotAllowed` (405) if there is none."""
        method = request.method
        websocket = method == "CONNECT" and request.is_websocket
        serving = _serving_method(cls.allowed_methods, method, websocket=websocket)
        if serving is None:
            # Method routes beside the view on its path (app.post(path)(fn)) are allowed too.
            raise HTTPMethodNotAllowed(method, cls.allowed_methods | request.match_info.allowed)
        return _handler_attribute(serving)


class AsyncView(View):
    """A class-based view with ``async def`` handlers: one instance per request, dispatched by method.

    Subclasses implement handlers such as ``async def get(self)``, ``post`` or ``propfind``
    (no arguments; the request is :attr:`request`) and return a response,
    or ``None`` after a WebSocket session. ``HEAD`` is served by ``get``
    unless the view implements ``head``; a WebSocket extended CONNECT
    (HTTP/2, HTTP/3) is served by ``get`` unless it implements ``connect``.
    Any other method answers ``405 Method Not Allowed`` with an ``Allow``
    header listing :attr:`allowed_methods`.

    Register with :meth:`Application.add_view` (or any route decorator).
    Override :meth:`dispatch` to wrap every method of a view family, e.g.
    to turn domain exceptions into responses in one place.

    :class:`SyncView` is the same with plain ``def`` handlers. The method
    names above are reserved for handlers, and a class cannot mix the two
    kinds: a plain ``def get(self)`` (or ``def dispatch(self)``) in a
    ``AsyncView`` is a ``TypeError`` when the class is defined. A decorator that
    wraps an ``async def`` handler in a plain function must mark the wrapper
    with :func:`inspect.markcoroutinefunction`.

    A method route on the same path takes precedence over the view for its
    method (``app.post(path)(fn)`` next to ``app.add_view(path, V)``), on
    static and dynamic paths alike.

    >>> class User(AsyncView):
    ...     async def get(self) -> Response:
    ...         return json_response(await load(self.request.match_info["id"]))
    >>> app.add_view("/users/{id}", User)
    """

    __slots__ = ()
    _async = True
    request: AsyncRequest

    def __init__(self, request: AsyncRequest) -> None:
        self.request = request

    def __await__(self) -> Generator[Any, None, StreamResponse | None]:
        """``await AsyncView(request)`` runs :meth:`dispatch` (how routes call a view class)."""
        return self.dispatch().__await__()

    async def dispatch(self) -> StreamResponse | None:
        """Call the method handler of :attr:`request`, or raise :class:`HTTPMethodNotAllowed`.

        The single entry point of every request to the view: override it
        (and ``await super().dispatch()``) to wrap all handler methods.
        """
        handler = getattr(self, self._handler_name(self.request))
        return await cast("Callable[[], Awaitable[StreamResponse | None]]", handler)()


class SyncView(View):
    """A class-based view with plain ``def`` handlers; otherwise exactly like :class:`AsyncView`.

    Handlers receive a :class:`~wirehawk.web.SyncRequest` as :attr:`request`
    and run where plain function handlers run: on the worker threads (in the
    ``AUTO`` and ``THREADED`` execution modes). Override :meth:`dispatch` to
    wrap them. An ``async def`` handler or ``dispatch`` in a ``SyncView`` is
    a ``TypeError`` when the class is defined.

    >>> class Report(SyncView):
    ...     def post(self) -> Response:
    ...         return json_response({"bytes": len(self.request.read())})
    >>> app.add_view("/report", Report)
    """

    __slots__ = ()
    _async = False
    request: SyncRequest

    def __init__(self, request: SyncRequest) -> None:
        self.request = request

    def dispatch(self) -> StreamResponse | None:
        """Call the method handler of :attr:`request`, or raise :class:`HTTPMethodNotAllowed`.

        The single entry point of every request to the view: override it
        (and ``return super().dispatch()``) to wrap all handler methods.
        """
        handler = getattr(self, self._handler_name(self.request))
        return cast("Callable[[], StreamResponse | None]", handler)()


def _call_sync_view(view: type[SyncView], request: SyncRequest) -> StreamResponse | None:
    """Run one request through a :class:`SyncView` class (the route's callable)."""
    return view(request).dispatch()


def _serving_method(allowed: frozenset[str], method: str, *, websocket: bool) -> str | None:
    """The implemented method that serves a ``method`` request, or ``None`` (405)."""
    if method in allowed:
        return method
    if method == "HEAD" or (method == "CONNECT" and websocket):
        return "GET" if "GET" in allowed else None
    return None
