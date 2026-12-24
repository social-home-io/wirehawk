"""URL routing: static paths in a dict, dynamic ``{name}`` / ``{name:regex}`` patterns compiled once."""

from __future__ import annotations

import functools
import re
from abc import ABC, abstractmethod
from collections.abc import Awaitable, Callable, Collection, Iterator, Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, NoReturn, TypeAlias, TypedDict, Unpack, cast

from ._fields import check_timeout, is_async_callable, is_token
from .auth import NetworksOption, check_access, check_networks
from .cors import CORSConfig, check_cors
from .view import AsyncView, SyncView, View, _call_sync_view, _handler_attribute, _serving_method

if TYPE_CHECKING:
    from .exceptions import HTTPException
    from .request import AsyncRequest, SyncRequest
    from .response import StreamResponse
    from .signed_links import SignedLinks

__all__ = [
    "AsyncRouteHandler",
    "Handler",
    "MatchInfo",
    "Route",
    "RouteDecorators",
    "RouteDef",
    "RouteMatch",
    "RouteTableDef",
    "Router",
    "SyncRouteHandler",
]

#: ``async def h(request: AsyncRequest) -> StreamResponse | HTTPException | None`` (``None``: a
#: WebSocket handler), or an object with such an ``async def __call__``.
AsyncRouteHandler: TypeAlias = "Callable[[AsyncRequest], Awaitable[StreamResponse | HTTPException | None]]"
#: ``def h(request: SyncRequest) -> StreamResponse | HTTPException | None``: runs on a worker thread.
SyncRouteHandler: TypeAlias = "Callable[[SyncRequest], StreamResponse | HTTPException | None]"
#: A request handler. Which kind it is is decided at registration
#: (:attr:`Route.is_async`): coroutine functions and :class:`AsyncView` classes
#: get an :class:`AsyncRequest`, anything else (:class:`SyncView` classes too) a
#: :class:`SyncRequest`.
Handler: TypeAlias = "AsyncRouteHandler | SyncRouteHandler | type[SyncView]"

_PARAM = re.compile(r"\{(?P<name>[A-Za-z_][A-Za-z0-9_]*)(?::(?P<regex>[^{}]*(?:\{[^{}]*\}[^{}]*)*))?\}")


#: Stands for an encoded slash (``%2F``) in the path that routes match: data, not a separator
#: (RFC 3986 2.2). A lone surrogate, which no decoded path can hold.
_ENCODED_SLASH = "\udc2f"


def _route_method(method: str) -> str:
    # Validate before uppercasing: some non-ASCII characters uppercase to ASCII.
    # The wildcard "*" is itself a valid token.
    if not is_token(method):
        raise ValueError(f"invalid HTTP method: {method!r}")
    return str.upper(method)


class MatchInfo(dict[str, str]):
    """Path parameters of the matched route (``request.match_info["id"]``)."""

    __slots__ = ("allowed", "route")

    def __init__(
        self, route: Route | None = None, params: Mapping[str, str] | None = None, allowed: frozenset[str] = frozenset()
    ) -> None:
        super().__init__(params or {})
        self.route = route
        # Methods valid for the path when no route matched (405), or for a "*"
        # route (a view) the method routes beside it, which its own 405 includes.
        self.allowed = allowed

    def _raise_unmatched(self, method: str) -> NoReturn:
        """Raise 404/405 for a request without a matching route."""
        from .exceptions import HTTPMethodNotAllowed, HTTPNotFound

        if self.allowed:
            raise HTTPMethodNotAllowed(method, self.allowed)
        raise HTTPNotFound()


@dataclass(slots=True)
class Route:
    """One (method, path) -> handler mapping."""

    method: str  # "*" matches any method
    path: str
    handler: Handler
    name: str | None = None
    is_async: bool = False
    regex: re.Pattern[str] | None = None  # None: static path
    # A Route may carry a prefix matcher instead (static file trees).
    prefix: bool = False
    #: What the dispatcher calls with the request: the handler, or for a
    #: :class:`SyncView` a function that instantiates and dispatches it.
    call: AsyncRouteHandler | SyncRouteHandler = field(init=False, repr=False, compare=False)
    #: Request body cap for this route (0 = unlimited); ``None``: the
    #: server's ``ServerLimits.max_body_size``. Raising it above the server
    #: limit is allowed: the native layer holds an oversized body back until
    #: the route is known.
    max_body_size: int | None = None
    #: Seconds a body read may wait for the client; ``None``: the server's ``ServerTimeouts.body_read``.
    body_read_timeout: float | None = None
    #: Seconds the client may take none of the response; ``None``: the server's ``ServerTimeouts.write``.
    write_timeout: float | None = None
    #: Which other web origins may read the responses; ``None``: the application's ``cors``.
    cors: CORSConfig | None = None
    #: Callable without credentials, although the application has an ``auth`` config.
    public: bool = False
    #: What ``AuthConfig.authorize`` must grant the principal (a ``frozenset`` once the route is made).
    permissions: Collection[str] = ()
    #: Which clients may call it, by ``Request.client_ip``: a :class:`NetworkList`, or fixed networks (a tuple
    #: once the route is made). ``None``: the application's ``networks``.
    networks: NetworksOption = None
    #: Requires a valid link of these, besides what ``public`` and ``permissions`` ask for.
    signed: SignedLinks | None = None

    def __post_init__(self) -> None:
        self.method = _route_method(self.method)
        self.permissions = check_access(self.public, self.permissions)
        self.networks = check_networks(self.networks)
        _check_signed(self.signed, self.method, self.handler)
        _check_options(self.max_body_size, self.body_read_timeout, self.write_timeout, self.cors)
        if not self.path.startswith("/"):
            raise ValueError(f"route path must start with '/': {self.path!r}")
        if isinstance(self.handler, type):
            _check_view(self.handler, self.method)
        if isinstance(self.handler, type) and issubclass(self.handler, SyncView):
            self.call = functools.partial(_call_sync_view, self.handler)
        else:
            self.call = cast("AsyncRouteHandler | SyncRouteHandler", self.handler)
        self.is_async = _is_async(self.handler)
        if not self.prefix and _PARAM.search(self.path):
            self.regex = _compile(self.path)

    @property
    def dynamic(self) -> bool:
        return self.regex is not None or self.prefix

    @property
    def _label(self) -> str:
        """What names the route in logs and events: its pattern."""
        return self.path.rstrip("/") + "/{tail}" if self.prefix else self.path

    def match(self, path: str) -> dict[str, str] | None:
        if self.prefix:
            if _ENCODED_SLASH in path:
                return None  # no file name holds a slash
            base = self.path.rstrip("/")
            if path == base or path.startswith(base + "/"):
                return {"tail": path[len(base) + 1 :]}
            return None
        if self.regex is None:
            return {} if path == self.path else None
        m = self.regex.fullmatch(path)
        if m is None:
            return None
        params = m.groupdict()
        if _ENCODED_SLASH in path:
            return {k: v and v.replace(_ENCODED_SLASH, "/") for k, v in params.items()}
        return params

    def url_for(self, **params: str) -> str:
        if self.regex is None:
            return self.path
        from urllib.parse import quote

        def sub(m: re.Match[str]) -> str:
            value = params[m.group("name")]
            return quote(str(value), safe="")

        return _PARAM.sub(sub, self.path)


def _check_view(cls: type, method: str) -> None:
    """Refuse classes other than views, and views that cannot serve ``method``."""
    if issubclass(cls, AsyncView):
        base: type[AsyncView | SyncView] = AsyncView
    elif issubclass(cls, SyncView):
        base = SyncView
    else:
        raise TypeError(
            f"route handler {cls.__qualname__} is a class: class-based views subclass AsyncView or SyncView"
        )
    kind = "async def" if base is AsyncView else "def"
    if not cls.allowed_methods:
        if cls.dispatch is base.dispatch:  # an own dispatch() may serve requests without method handlers
            raise TypeError(f"view {cls.__qualname__} implements no HTTP method ({kind} get(self), ...)")
    elif method != "*" and _serving_method(cls.allowed_methods, method, websocket=True) is None:
        raise ValueError(
            f"view {cls.__qualname__} does not implement {method} ({kind} {_handler_attribute(method)}(self))"
        )


_SIGNED_METHODS = frozenset({"GET", "HEAD"})
_MAX_BODY_SIZE = 2**63 - 1  # the native cap is a uint64; Content-Length fits an int64


def _check_body_size(size: object) -> int:
    """Validate a body cap: an ``int`` in 0 ... 2**63 - 1 (0 = unlimited)."""
    if not isinstance(size, int) or isinstance(size, bool):
        raise TypeError(f"max_body_size must be an int, got {type(size).__name__}")
    if not 0 <= size <= _MAX_BODY_SIZE:
        raise ValueError(f"max_body_size must be between 0 and 2**63 - 1, got {size!r}")
    return size


def _check_options(max_body_size: object, body_read_timeout: object, write_timeout: object, cors: object) -> None:
    """Validate the options of a route (``None``: the server's value)."""
    if max_body_size is not None:
        _check_body_size(max_body_size)
    if body_read_timeout is not None:
        check_timeout("body_read_timeout", body_read_timeout)
    if write_timeout is not None:
        check_timeout("write_timeout", write_timeout)
    check_cors(cors)


def _check_signed(signed: object, method: str, handler: Handler | None = None) -> None:
    """Validate the ``signed`` option (``None``: not set): links are for ``GET`` and ``HEAD`` only.

    A ``*`` route needs a view that has no other methods. Decorators don't know the handler yet (``None``).
    """
    if signed is None:
        return
    from .signed_links import SignedLinks  # import cycle

    if not isinstance(signed, SignedLinks):
        raise TypeError(f"signed must be a SignedLinks, got {type(signed).__name__}")
    method = _route_method(method)
    if method != "*":
        if method not in _SIGNED_METHODS:
            raise ValueError(f"signed links allow GET and HEAD only, not {method}")
    elif handler is not None:
        methods = handler.allowed_methods if isinstance(handler, type) and issubclass(handler, View) else None
        if not methods:
            raise ValueError("signed links allow GET and HEAD only, but this route takes every method")
        if other := methods - _SIGNED_METHODS:
            raise ValueError(
                f"signed links allow GET and HEAD only, but {getattr(handler, '__qualname__', handler)} "
                f"also has {', '.join(sorted(other))}"
            )


def _is_async(handler: Handler) -> bool:
    if isinstance(handler, type):  # a view class (checked by _check_view); calling an AsyncView returns an awaitable
        return issubclass(handler, AsyncView)
    return is_async_callable(handler)


def _compile(path: str) -> re.Pattern[str]:
    parts: list[str] = []
    pos = 0
    names: set[str] = set()
    for m in _PARAM.finditer(path):
        parts.append(re.escape(path[pos : m.start()]))
        name, rx = m.group("name"), m.group("regex")
        if name in names:
            raise ValueError(f"duplicate route parameter {name!r} in {path!r}")
        names.add(name)
        parts.append(f"(?P<{name}>{rx or '[^/]+'})")
        pos = m.end()
    parts.append(re.escape(path[pos:]))
    return re.compile("".join(parts))


@dataclass(frozen=True, slots=True)
class RouteMatch:
    """Router lookup result: a route, or the methods allowed on the path (405).

    A ``*`` route (a view) also carries the methods of the routes beside it.
    """

    route: Route | None
    params: dict[str, str]
    allowed: frozenset[str] = frozenset()


class Router:
    """Resolves requests to routes. Static paths are O(1) dict lookups.

    The routes of one path (a static path, or one dynamic pattern) resolve
    as: the request method, then GET for HEAD, then ``*``. Dynamic patterns
    are tried in registration order; a pattern's other routes are consulted
    once one of its routes serves the request. (Behaviour change with views:
    before, the first matching dynamic route won even if it was ``*`` and a
    method route of the same pattern followed, and ``*`` beat GET for HEAD.)
    """

    __slots__ = ("_by_name", "_dynamic", "_dynamic_methods", "_frozen", "_siblings", "_static")

    def __init__(self) -> None:
        self._static: dict[str, dict[str, Route]] = {}
        self._dynamic: list[Route] = []
        # Dynamic routes by path and method: a method route beside a "*" route
        # (an AsyncView) on the same pattern wins for its method, as on static paths.
        self._dynamic_methods: dict[str, dict[str, Route]] = {}
        # Per path (or pattern): its method routes, for the 405 of a "*" route (a view) beside them.
        self._siblings: dict[str, frozenset[str]] = {}
        self._by_name: dict[str, Route] = {}
        self._frozen = False

    def add(self, route: Route) -> Route:
        if self._frozen:
            raise RuntimeError("routes cannot be added after the server started")
        if route.name:
            if route.name in self._by_name:
                raise ValueError(f"duplicate route name {route.name!r}")
            self._by_name[route.name] = route
        if route.dynamic:
            self._dynamic.append(route)
            if route.prefix:
                return route
            methods = self._dynamic_methods.setdefault(route.path, {})
            methods.setdefault(route.method, route)
        else:
            methods = self._static.setdefault(route.path, {})
            if route.method in methods:
                raise ValueError(f"duplicate route {route.method} {route.path}")
            methods[route.method] = route
        self._siblings[route.path] = frozenset(methods).difference(("*",))
        return route

    def add_route(
        self,
        method: str,
        path: str,
        handler: Handler,
        *,
        name: str | None = None,
        max_body_size: int | None = None,
        body_read_timeout: float | None = None,
        write_timeout: float | None = None,
        cors: CORSConfig | None = None,
        public: bool = False,
        permissions: Collection[str] = (),
        networks: NetworksOption = None,
        signed: SignedLinks | None = None,
    ) -> Route:
        return self.add(
            Route(
                method,
                path,
                handler,
                name,
                max_body_size=max_body_size,
                body_read_timeout=body_read_timeout,
                write_timeout=write_timeout,
                cors=cors,
                public=public,
                permissions=permissions,
                networks=networks,
                signed=signed,
            )
        )

    def add_view(
        self,
        path: str,
        view: type[View],
        *,
        name: str | None = None,
        max_body_size: int | None = None,
        body_read_timeout: float | None = None,
        write_timeout: float | None = None,
        cors: CORSConfig | None = None,
        public: bool = False,
        permissions: Collection[str] = (),
        networks: NetworksOption = None,
        signed: SignedLinks | None = None,
    ) -> Route:
        """Route every method at ``path`` to a :class:`~wirehawk.web.AsyncView` or :class:`~wirehawk.web.SyncView`.

        The view answers 405 itself for methods it does not implement.
        """
        # A View is an AsyncView (an AsyncRouteHandler) or a SyncView: _check_view() verifies it.
        return self.add(
            Route(
                "*",
                path,
                cast("Handler", view),
                name,
                max_body_size=max_body_size,
                body_read_timeout=body_read_timeout,
                write_timeout=write_timeout,
                cors=cors,
                public=public,
                permissions=permissions,
                networks=networks,
                signed=signed,
            )
        )

    def freeze(self) -> None:
        self._frozen = True

    def __iter__(self) -> Iterator[Route]:
        for methods in self._static.values():
            yield from methods.values()
        yield from self._dynamic

    def __len__(self) -> int:
        return sum(len(m) for m in self._static.values()) + len(self._dynamic)

    def named(self, name: str) -> Route:
        return self._by_name[name]

    def resolve(self, method: str, path: str) -> RouteMatch:
        allowed: set[str] = set()
        methods = self._static.get(path)
        if methods is not None:
            route = _pick(methods, method)
            if route is not None:
                return self._match(route, {})
            allowed.update(methods)
        # Dynamic routes are tried in registration order, one at a time; the
        # routes of the same pattern are consulted only once the walked route
        # itself serves the request (so a pattern never jumps ahead of another).
        for route in self._dynamic:
            params = route.match(path)
            if params is None:
                continue
            if route.method == method:
                return self._match(route, params)
            if route.method == "*" or (method == "HEAD" and route.method == "GET"):
                if route.prefix:  # a file tree: one route per prefix
                    return RouteMatch(route, params)
                # Same precedence as on static paths: the method, then GET for HEAD, then "*".
                return self._match(_pick(self._dynamic_methods[route.path], method) or route, params)
            allowed.add(route.method)
        return RouteMatch(None, {}, frozenset(allowed))

    def _match(self, route: Route, params: dict[str, str]) -> RouteMatch:
        """A match; a ``*`` route (a view) also gets the methods of the other routes on its path (for 405s)."""
        if route.method != "*":
            return RouteMatch(route, params)
        return RouteMatch(route, params, self._siblings.get(route.path, frozenset()))


def _pick(methods: Mapping[str, Route], method: str) -> Route | None:
    """The route for ``method`` among the routes of one path: the method, then GET for HEAD, then ``*``."""
    route = methods.get(method)
    if route is None and method == "HEAD":
        route = methods.get("GET")
    return route or methods.get("*")


@dataclass(frozen=True, slots=True)
class RouteDef:
    method: str
    path: str
    handler: Handler
    name: str | None = None
    max_body_size: int | None = None
    body_read_timeout: float | None = None
    write_timeout: float | None = None
    cors: CORSConfig | None = None
    public: bool = False
    permissions: Collection[str] = ()
    networks: NetworksOption = None
    signed: SignedLinks | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "method", _route_method(self.method))


def _check_path(path: object) -> None:
    """Fail at decoration time on a non-``str`` path (e.g. aiohttp-style ``app.get(KEY)``)."""
    if not isinstance(path, str):
        raise TypeError(
            f"route path must be a str, not {type(path).__name__}; to read application state use app.state.get(key)"
        )


class RouteOptions(TypedDict, total=False):
    """The options every route decorator takes, see :meth:`RouteDecorators.route`."""

    max_body_size: int | None
    body_read_timeout: float | None
    write_timeout: float | None
    cors: CORSConfig | None
    public: bool
    permissions: Collection[str]
    networks: NetworksOption
    signed: SignedLinks | None


class RouteDecorators(ABC):
    """The route decorators of :class:`~wirehawk.web.Application` and :class:`RouteTableDef`.

    Each returns the decorated handler unchanged (its type included), so
    decorated functions keep their signatures for type checkers.
    """

    __slots__ = ()

    @abstractmethod
    def _register(
        self,
        method: str,
        path: str,
        handler: Handler,
        name: str | None,
        *,
        max_body_size: int | None = None,
        body_read_timeout: float | None = None,
        write_timeout: float | None = None,
        cors: CORSConfig | None = None,
        public: bool = False,
        permissions: Collection[str] = (),
        networks: NetworksOption = None,
        signed: SignedLinks | None = None,
    ) -> None: ...

    def route[H: Handler](
        self,
        method: str,
        path: str,
        *,
        name: str | None = None,
        max_body_size: int | None = None,
        body_read_timeout: float | None = None,
        write_timeout: float | None = None,
        cors: CORSConfig | None = None,
        public: bool = False,
        permissions: Collection[str] = (),
        networks: NetworksOption = None,
        signed: SignedLinks | None = None,
    ) -> Callable[[H], H]:
        """Register a handler.

        ``max_body_size`` caps its request bodies (0 = unlimited),
        ``body_read_timeout`` and ``write_timeout`` (seconds) bound a client
        that stops sending the body or taking the response. ``None``: the
        server's values. ``cors`` replaces the application's
        :class:`~wirehawk.web.CORSConfig`. With an
        :class:`~wirehawk.web.AuthConfig`, a ``public`` route needs no
        credentials, and ``permissions`` are what the caller must have.
        ``networks`` refuses clients whose :attr:`Request.client_ip` is in none
        of them, ``public`` or not. A :class:`~wirehawk.web.NetworkList` can
        change at runtime. ``None``: the application's ``networks``.
        ``signed`` requires a valid link of these
        :class:`~wirehawk.web.SignedLinks` as well (``GET`` and ``HEAD`` only).
        """
        _check_path(path)
        _check_options(max_body_size, body_read_timeout, write_timeout, cors)
        check_access(public, permissions)
        networks = check_networks(networks)
        _check_signed(signed, method)

        def decorator(handler: H) -> H:
            self._register(
                method,
                path,
                handler,
                name,
                max_body_size=max_body_size,
                body_read_timeout=body_read_timeout,
                write_timeout=write_timeout,
                cors=cors,
                public=public,
                permissions=permissions,
                networks=networks,
                signed=signed,
            )
            return handler

        return decorator

    def get[H: Handler](
        self, path: str, *, name: str | None = None, **options: Unpack[RouteOptions]
    ) -> Callable[[H], H]:
        """GET (HEAD requests are served by the GET route unless a HEAD route exists)."""
        return self.route("GET", path, name=name, **options)

    def head[H: Handler](
        self, path: str, *, name: str | None = None, **options: Unpack[RouteOptions]
    ) -> Callable[[H], H]:
        return self.route("HEAD", path, name=name, **options)

    def post[H: Handler](
        self, path: str, *, name: str | None = None, **options: Unpack[RouteOptions]
    ) -> Callable[[H], H]:
        return self.route("POST", path, name=name, **options)

    def put[H: Handler](
        self, path: str, *, name: str | None = None, **options: Unpack[RouteOptions]
    ) -> Callable[[H], H]:
        return self.route("PUT", path, name=name, **options)

    def patch[H: Handler](
        self, path: str, *, name: str | None = None, **options: Unpack[RouteOptions]
    ) -> Callable[[H], H]:
        return self.route("PATCH", path, name=name, **options)

    def delete[H: Handler](
        self, path: str, *, name: str | None = None, **options: Unpack[RouteOptions]
    ) -> Callable[[H], H]:
        return self.route("DELETE", path, name=name, **options)

    def options[H: Handler](
        self, path: str, *, name: str | None = None, **options: Unpack[RouteOptions]
    ) -> Callable[[H], H]:
        return self.route("OPTIONS", path, name=name, **options)

    def view[H: Handler](
        self, path: str, *, name: str | None = None, **options: Unpack[RouteOptions]
    ) -> Callable[[H], H]:
        """Every method (``*``): the handler dispatches on ``request.method`` itself (e.g. an :class:`AsyncView`)."""
        return self.route("*", path, name=name, **options)

    def websocket[H: Handler](
        self,
        path: str,
        *,
        name: str | None = None,
        public: bool = False,
        permissions: Collection[str] = (),
        networks: NetworksOption = None,
    ) -> Callable[[H], H]:
        """Route for WebSocket handlers (GET upgrades and HTTP/2-3 extended CONNECT).

        ``public``, ``permissions`` and ``networks`` as in :meth:`route`; the guard answers the handshake.
        """
        _check_path(path)
        check_access(public, permissions)
        networks = check_networks(networks)

        def decorator(handler: H) -> H:
            self._register("GET", path, handler, name, public=public, permissions=permissions, networks=networks)
            # A tunnel: never body-capped.
            self._register("CONNECT", path, handler, None, public=public, permissions=permissions, networks=networks)
            return handler

        return decorator


@dataclass(slots=True)
class RouteTableDef(RouteDecorators):
    """Decorator-based route collection (``routes = RouteTableDef(); @routes.get("/")``)."""

    routes: list[RouteDef] = field(default_factory=list)

    def _register(
        self,
        method: str,
        path: str,
        handler: Handler,
        name: str | None,
        *,
        max_body_size: int | None = None,
        body_read_timeout: float | None = None,
        write_timeout: float | None = None,
        cors: CORSConfig | None = None,
        public: bool = False,
        permissions: Collection[str] = (),
        networks: NetworksOption = None,
        signed: SignedLinks | None = None,
    ) -> None:
        self.routes.append(
            RouteDef(
                method,
                path,
                handler,
                name,
                max_body_size,
                body_read_timeout,
                write_timeout,
                cors,
                public,
                permissions,
                networks,
                signed,
            )
        )

    def __iter__(self) -> Iterator[RouteDef]:
        return iter(self.routes)
