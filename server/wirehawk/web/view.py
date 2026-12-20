"""Class-based views: one instance per request, dispatched by HTTP method."""

from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable, Generator
from typing import TYPE_CHECKING, Any, ClassVar, cast

from .exceptions import HTTPMethodNotAllowed

if TYPE_CHECKING:
    from .request import Request
    from .response import StreamResponse

__all__ = ["View"]

#: The methods a view can implement, as ``async def get(self)``, ``async def post(self)``, ...
_VIEW_METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE")


class View:
    """A class-based view: one instance per request, dispatched by HTTP method.

    Subclasses implement ``async def get(self)``, ``post``, ``put``,
    ``patch``, ``delete``, ``head``, ``options``, ``connect`` or ``trace``
    (no arguments; the request is :attr:`request`) and return a response,
    or ``None`` after a WebSocket session. ``HEAD`` is served by ``get``
    unless the view implements ``head``; a WebSocket extended CONNECT
    (HTTP/2, HTTP/3) is served by ``get`` unless it implements ``connect``.
    Any other method answers ``405 Method Not Allowed`` with an ``Allow``
    header listing :attr:`allowed_methods`.

    Register with :meth:`Application.add_view` (or any route decorator).
    Override :meth:`dispatch` to wrap every method of a view family, e.g.
    to turn domain exceptions into responses in one place.

    The method names above are reserved for handlers. Views are ``async``
    only: a plain ``def get(self)`` or ``def dispatch(self)`` is a
    ``TypeError`` when the class is defined, and a server in threaded mode
    refuses views.

    A method route on the same path takes precedence over the view for its
    method (``app.post(path)(fn)`` next to ``app.add_view(path, V)``), on
    static and dynamic paths alike.

    >>> class User(View):
    ...     async def get(self) -> Response:
    ...         return json_response(await load(self.request.match_info["id"]))
    >>> app.add_view("/users/{id}", User)
    """

    __slots__ = ("request",)

    #: The HTTP methods this class implements (upper case). Computed once, when
    #: the class is defined: method handlers assigned to the class later are ignored.
    allowed_methods: ClassVar[frozenset[str]] = frozenset()

    def __init_subclass__(cls, **kwargs: Any) -> None:
        super().__init_subclass__(**kwargs)
        if not inspect.iscoroutinefunction(cls.dispatch):
            raise TypeError(f"{cls.__qualname__}.dispatch() must be an async def: views run on the event loop")
        methods: set[str] = set()
        for method in _VIEW_METHODS:
            name = method.lower()
            attr = getattr(cls, name, None)
            if attr is None:
                continue
            if not inspect.isfunction(attr):
                raise TypeError(
                    f"{cls.__qualname__}.{name} is reserved for the {method} handler (an async def {name}(self))"
                )
            if not inspect.iscoroutinefunction(attr):
                raise TypeError(f"{cls.__qualname__}.{name}() must be an async def: views run on the event loop")
            methods.add(method)
        cls.allowed_methods = frozenset(methods)

    def __init__(self, request: Request) -> None:
        self.request = request

    def __await__(self) -> Generator[Any, None, StreamResponse | None]:
        """``await View(request)`` runs :meth:`dispatch` (how routes call a view class)."""
        return self.dispatch().__await__()

    async def dispatch(self) -> StreamResponse | None:
        """Call the method handler of :attr:`request`, or raise :class:`HTTPMethodNotAllowed`.

        The single entry point of every request to the view: override it
        (and ``await super().dispatch()``) to wrap all handler methods.
        """
        request = self.request
        websocket = request.method == "CONNECT" and request.is_websocket
        method = _serving_method(self.allowed_methods, request.method, websocket=websocket)
        if method is None:
            raise HTTPMethodNotAllowed(request.method, self.allowed_methods)
        handler = cast("Callable[[], Awaitable[StreamResponse | None]]", getattr(self, method.lower()))
        return await handler()


def _serving_method(allowed: frozenset[str], method: str, *, websocket: bool) -> str | None:
    """The implemented method that serves a ``method`` request, or ``None`` (405)."""
    if method in allowed:
        return method
    if method == "HEAD" or (method == "CONNECT" and websocket):
        return "GET" if "GET" in allowed else None
    return None
