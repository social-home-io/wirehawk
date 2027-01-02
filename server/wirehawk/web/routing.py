"""URL routing: static paths in a dict, dynamic ``{name}`` / ``{name:regex}`` patterns compiled once."""

from __future__ import annotations

import functools
import logging
import operator
import re
import threading
from abc import ABC, abstractmethod
from collections.abc import Awaitable, Callable, Collection, Hashable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from enum import Enum, StrEnum
from pathlib import Path
from types import TracebackType
from typing import TYPE_CHECKING, Any, NoReturn, Self, TypeAlias, TypedDict, Unpack, cast

from ._fields import check_timeout, is_async_callable, is_token
from .auth import AuthConfig, AuthPolicy, NetworksOption, check_access, check_auth, check_networks
from .cors import CORSConfig, check_cors
from .cross_site import CrossSite, check_route_cross_site
from .plain_http import PlainHTTPOption, check_route_plain_http
from .view import AsyncView, SyncView, View, _call_sync_view, _handler_attribute, _serving_method

if TYPE_CHECKING:
    from ._gateway import Gateway
    from .exceptions import HTTPException
    from .rate_limit import Limits, RateLimitOption
    from .request import AsyncRequest, SyncRequest
    from .response import StreamResponse
    from .signed_links import SignedLinks
    from .signed_requests import SignedRequests
    from .static import StaticFiles

__all__ = [
    "AsyncRouteHandler",
    "BodyDelivery",
    "DefaultLimit",
    "Handler",
    "MatchInfo",
    "Route",
    "RouteDecorators",
    "RouteDef",
    "RouteMatch",
    "RouteMethods",
    "RouteTableDef",
    "RouteUpdate",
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

log = logging.getLogger("wirehawk.web")

_PARAM = re.compile(r"\{(?P<name>[A-Za-z_][A-Za-z0-9_]*)(?::(?P<regex>[^{}]*(?:\{[^{}]*\}[^{}]*)*))?\}")


#: Stands for an encoded slash (``%2F``) in the path that routes match: data, not a separator
#: (RFC 3986 2.2). A lone surrogate, which no decoded path can hold.
_ENCODED_SLASH = "\udc2f"


class BodyDelivery(StrEnum):
    """When a route's handler starts, seen from the request body."""

    #: At once: the handler reads the body while it arrives. (Up to
    #: ``ServerLimits.inline_body_limit``, a body of known size is there already.)
    STREAM = "stream"
    #: Once the whole body is there, in memory. No thread waits for it, after bans, networks and the login.
    COMPLETE = "complete"


class DefaultLimit(Enum):
    """Stands for the application's ``rate_limit`` on a route that has none of its own, not even ``None``."""

    APPLICATION = "application"


class AccessOptions(TypedDict, total=False):
    """The options of a route that say who may call it, WebSocket routes too: see :meth:`RouteDecorators.websocket`."""

    permissions: Collection[str]
    networks: NetworksOption
    plain_http: PlainHTTPOption | None
    auth_policy: AuthPolicy
    auth: AuthConfig[Any] | None
    rate_limit: RateLimitOption


class StaticOptions(AccessOptions, total=False):
    """The options of a route for files, see :meth:`RouteMethods.add_static`."""

    write_timeout: float | None
    cors: CORSConfig | None
    signed: SignedLinks | SignedRequests | None


class RouteOptions(StaticOptions, total=False):
    """The options of a route, see :meth:`RouteDecorators.route`.

    Every way to register a route passes them on as they are. A new one
    belongs here, or in one of the classes above, in :class:`Route` and in
    :class:`RouteDef`.
    """

    max_body_size: int | None
    body_read_timeout: float | None
    body_total_timeout: float | None
    body: BodyDelivery
    cross_site: CrossSite


_ACCESS_OPTIONS = frozenset(AccessOptions.__annotations__)
_STATIC_OPTIONS = frozenset(StaticOptions.__annotations__)
_ROUTE_OPTIONS = tuple(RouteOptions.__annotations__)


def _check_known(options: Mapping[str, object], known: Collection[str] = _ROUTE_OPTIONS) -> None:
    if unknown := options.keys() - set(known):  # Route has fields that are none of them
        raise TypeError(f"unknown route options: {', '.join(sorted(unknown))}")


def _route(method: str, path: str, handler: Handler, name: str | None, options: RouteOptions) -> Route:
    _check_known(options)
    return Route(method, path, handler, name, **options)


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
        if params:
            super().__init__(params)
        self.route = route
        # Methods valid for the path when no route matched (405), or for a "*"
        # route (a view) the method routes beside it, which its own 405 includes.
        self.allowed = allowed

    def _set(self, match: RouteMatch) -> None:
        """Take over what the router found: the dispatcher makes this object before it knows the route."""
        self.route = match.route
        self.allowed = match.allowed
        if match.params:
            self.update(match.params)

    def _raise_unmatched(self, method: str) -> NoReturn:
        """Raise 404/405 for a request without a matching route."""
        from .exceptions import HTTPMethodNotAllowed, HTTPNotFound

        if self.allowed:
            raise HTTPMethodNotAllowed(method, self.allowed)
        raise HTTPNotFound()


@dataclass(slots=True)
class Route:
    """One (method, path) -> handler mapping. A router reads it when it is added: don't change it afterwards.

    A subclass with its own :meth:`match`, and a route with its own ``regex``, are tried for every path.
    """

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
    #: Seconds a body may take to arrive; ``None``: the server's ``ServerTimeouts.body_total``.
    body_total_timeout: float | None = None
    #: Whether the handler starts at once or when the body is complete.
    body: BodyDelivery = BodyDelivery.STREAM
    #: Seconds the client may take none of the response; ``None``: the server's ``ServerTimeouts.write``.
    write_timeout: float | None = None
    #: Which other web origins may read the responses; ``None``: the application's ``cors``.
    cors: CORSConfig | None = None
    #: What ``AuthConfig.authorize`` must grant the principal (a ``frozenset`` once the route is made).
    permissions: Collection[str] = ()
    #: Which clients may call it, by ``Request.client_ip``: a :class:`NetworkList`, or fixed networks (a tuple
    #: once the route is made). ``None``: the application's ``networks``.
    networks: NetworksOption = None
    #: What becomes of a request over plain HTTP. With networks (as for ``networks``), their clients may use it
    #: and others are redirected. ``None``: the application's ``plain_http``.
    plain_http: PlainHTTPOption | None = None
    #: Requires a valid link of these, or a signature that these find valid, besides what ``auth_policy``
    #: and ``permissions`` ask for. :class:`SignedRequests` make ``body`` ``BodyDelivery.COMPLETE``.
    signed: SignedLinks | SignedRequests | None = None
    #: Whether ``auth`` must find a principal.
    auth_policy: AuthPolicy = AuthPolicy.REQUIRED
    #: Who may call it, in place of the application's ``auth`` (``None``: that one). Only this config is asked then.
    auth: AuthConfig[Any] | None = None
    #: Whether the application's ``cross_site`` config refuses requests of other sites.
    cross_site: CrossSite = CrossSite.CHECK
    #: How often it may be called: ``None`` for no limit, several as a tuple once the route is made.
    #: Without it, the application's ``rate_limit``.
    rate_limit: RateLimitOption | DefaultLimit = DefaultLimit.APPLICATION
    #: What each path of a dynamic route begins with, up to a "/" (a file tree also has its root, without it).
    #: Empty: unknown.
    _begins: str = field(default="", init=False, repr=False, compare=False)
    #: The same for the routes of one path or pattern, which stand in for each other by method. That is the path,
    #: unless a ``regex`` or :meth:`match` of the route's own decides what it answers.
    _pattern: Hashable = field(default="", init=False, repr=False, compare=False)
    #: The parameter of a path that ends with ``{name:.*}`` and has no other one: what follows ``_begins``.
    _rest: str | None = field(default=None, init=False, repr=False, compare=False)
    #: The handler, if it is a :class:`Gateway` and the route has no checks of its own, so that a request can go
    #: to it without the objects that they need.
    _gateway: Gateway | None = field(default=None, init=False, repr=False, compare=False)
    #: Whether there are limits or timeouts to set for each request.
    _limited: bool = field(default=False, init=False, repr=False, compare=False)
    #: The handler, if it is a ``StaticFiles`` that an event loop can serve without a worker thread.
    _static: StaticFiles | None = field(default=None, init=False, repr=False, compare=False)
    #: ``signed``, if it needs the body.
    _signature: SignedRequests | None = field(default=None, init=False, repr=False, compare=False)
    #: ``signed``, if it is links whose check has to be awaited.
    _awaited_links: SignedLinks | None = field(default=None, init=False, repr=False, compare=False)
    #: ``rate_limit``, by when the limits are counted.
    _limits: Limits | DefaultLimit | None = field(
        default=DefaultLimit.APPLICATION, init=False, repr=False, compare=False
    )

    def __post_init__(self) -> None:
        self.method = _route_method(self.method)
        self.permissions = check_access(self.permissions, self.auth_policy)
        self.networks = check_networks(self.networks)
        self.plain_http = check_route_plain_http(self.plain_http)
        check_auth(self.auth)
        if self.rate_limit is not DefaultLimit.APPLICATION:
            self._limits = limits = _check_rate_limit(self.rate_limit)
            self.rate_limit = None if limits is None else limits.all
        self._signature = _check_signed(self.signed, self.method, self.max_body_size, self.handler)
        if self._signature is not None:
            self.body = BodyDelivery.COMPLETE
        elif self.signed is not None and (links := cast("SignedLinks", self.signed))._check_async:
            self._awaited_links = links
        _check_options(
            self.max_body_size, self.body_read_timeout, self.body_total_timeout, self.write_timeout, self.cors
        )
        own = self.max_body_size, self.body_read_timeout, self.body_total_timeout, self.write_timeout
        self._limited = any(option is not None for option in own)
        check_route_cross_site(self.cross_site)
        _check_body_delivery(self.body, self.method, self.max_body_size)
        if not self.path.startswith("/"):
            raise ValueError(f"route path must start with '/': {self.path!r}")
        if isinstance(self.handler, type):
            _check_view(self.handler, self.method)
        if isinstance(self.handler, type) and issubclass(self.handler, SyncView):
            self.call = functools.partial(_call_sync_view, self.handler)
        else:
            self.call = cast("AsyncRouteHandler | SyncRouteHandler", self.handler)
        self.is_async = _is_async(self.handler)
        self._static = _static_files(self.handler)
        own_match = type(self).match is not Route.match
        self._pattern = self.path
        param = None if self.prefix else _PARAM.search(self.path)
        if self.prefix:
            self._begins = self.path.rstrip("/") + "/"
        elif param:
            self.regex = _compile(self.path)
            self._begins = self.path[: self.path.rindex("/", 0, param.start()) + 1]
        elif self.regex is not None:
            self._pattern = self.path, self.regex
        if own_match and self.dynamic:  # on a static path, match() isn't called
            self._pattern = self._pattern, type(self).match
        if own_match or not _keeps_to_its_place(self.path, self.regex):
            self._begins = ""
        elif param and self.path == f"{self._begins}{{{param['name']}:.*}}":
            self._rest = param["name"]
        if (
            getattr(self.handler, "_is_gateway", False) is True
            and self.signed is None
            and self.body is BodyDelivery.STREAM
            and (self.auth is None or self.public)
            and self._limits in (None, DefaultLimit.APPLICATION)
        ):
            self._gateway = cast("Gateway", self.handler)

    @property
    def public(self) -> bool:
        """Callable without credentials, although the route or the application has an ``auth`` config."""
        return self.auth_policy is AuthPolicy.PUBLIC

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
        if (name := self._rest) is not None and "\n" not in path:  # a mount: the same without the expression
            if not path.startswith(self._begins):
                return None
            params = {name: path[len(self._begins) :]}
        else:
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


def _keeps_to_its_place(path: str, regex: re.Pattern[str] | None) -> bool:
    """Whether what a parameter matches has no effect on the text before it: "a)|(b" closes the parameter's group."""
    if regex is None:
        return True
    for param in _PARAM.finditer(path):
        try:
            re.compile(param.group("regex") or "")
        except re.error:
            return False
    return True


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


def _check_options(
    max_body_size: object, body_read_timeout: object, body_total_timeout: object, write_timeout: object, cors: object
) -> None:
    """Validate the options of a route (``None``: the server's value)."""
    if max_body_size is not None:
        _check_body_size(max_body_size)
    if body_read_timeout is not None:
        check_timeout("body_read_timeout", body_read_timeout)
    if body_total_timeout is not None:
        check_timeout("body_total_timeout", body_total_timeout)
    if write_timeout is not None:
        check_timeout("write_timeout", write_timeout)
    check_cors(cors)


def _check_body_delivery(body: object, method: str, max_body_size: int | None) -> None:
    """Validate the ``body`` option of a route."""
    if not isinstance(body, BodyDelivery):
        raise TypeError(f"body must be a BodyDelivery, got {type(body).__name__}")
    if body is BodyDelivery.STREAM:
        return
    if method.upper() == "CONNECT":
        raise ValueError("a tunnel (CONNECT) has no complete body: BodyDelivery.COMPLETE is for other methods")
    if max_body_size == 0:
        raise ValueError("BodyDelivery.COMPLETE keeps the body in memory: it needs a max_body_size above 0")


def _check_signed(
    signed: object, method: str, max_body_size: int | None, handler: Handler | None = None
) -> SignedRequests | None:
    """Validate the ``signed`` option (``None``: not set); returns it if it needs the body.

    Links are for ``GET`` and ``HEAD`` only: a ``*`` route needs a view that has no other methods.
    Decorators don't know the handler yet (``None``).
    """
    if signed is None:
        return None
    from .signed_links import SignedLinks  # import cycle
    from .signed_requests import SignedRequests

    method = _route_method(method)
    if isinstance(signed, SignedRequests):
        if method == "CONNECT":
            raise ValueError("a tunnel (CONNECT) has no complete body to sign: signed requests are for other methods")
        if max_body_size == 0:
            raise ValueError("signed requests keep the body in memory: they need a max_body_size above 0")
        return signed
    if not isinstance(signed, SignedLinks):
        raise TypeError(f"signed must be a SignedLinks or SignedRequests, got {type(signed).__name__}")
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
    return None


def _check_rate_limit(value: object) -> Limits | None:
    from .rate_limit import check_rate_limit  # import cycle

    return check_rate_limit(value)


def _static_files(handler: Handler) -> StaticFiles | None:
    from .static import StaticFiles  # import cycle

    return handler if isinstance(handler, StaticFiles) and handler._is_native else None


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


class _RouteTable:
    """The routes of a :class:`Router` and their indexes: one consistent state.

    A started router never changes a table that requests may read: an update
    builds another one and publishes it with a single assignment. A request
    takes the table once and uses it for its preflight check and its route.
    """

    __slots__ = (
        "bars",
        "by_name",
        "by_prefix",
        "candidates",
        "cors",
        "dynamic",
        "dynamic_methods",
        "gateways",
        "longest_prefix",
        "mounts",
        "siblings",
        "sole_gateway",
        "static",
        "static_matches",
    )

    def __init__(self) -> None:
        self.static: dict[str, dict[str, Route]] = {}
        #: By method and path: what a request for a static route gets, made with the route (GET also for HEAD).
        #: Requests share these and must not change them. Not for "*" routes, which take any method.
        self.static_matches: dict[tuple[str, str], RouteMatch] = {}
        self.dynamic: list[Route] = []
        # The dynamic routes, with their place in that list, by the literal prefix of their paths: it ends with
        # "/", or is empty for those to try for every path. File trees also by the path of their root, which
        # has no "/" at its end.
        self.by_prefix: dict[str, list[tuple[int, Route]]] = {"": []}
        self.mounts: dict[str, list[tuple[int, Route]]] = {}
        self.longest_prefix = 0
        # Per longest of these prefixes (or root) that a path has: all routes that may match, in the order of
        # their registration. Each is put together when it is needed first, in any thread: they come out alike.
        self.candidates: dict[str, tuple[Route, ...]] = {}
        # Dynamic routes by pattern and method: a method route beside a "*" route
        # (an AsyncView) on the same pattern wins for its method, as on static paths.
        self.dynamic_methods: dict[Hashable, dict[str, Route]] = {}
        # Per path (or pattern): its method routes, for the 405 of a "*" route (a view) beside them.
        self.siblings: dict[Hashable, frozenset[str]] = {}
        self.by_name: dict[str, Route] = {}
        #: Whether a route has a CORS config of its own: only then (or with the
        #: application's) can a request be a preflight to answer.
        self.cors = False
        #: Whether a route has ``networks`` or ``plain_http`` of its own: only then (or with the application's)
        #: must they be checked.
        self.bars = False
        #: Whether a route has a ``_gateway``.
        self.gateways = False
        #: The route of a gateway that is mounted at "/", if there is no other one.
        self.sole_gateway: Route | None = None

    def add(self, route: Route) -> None:
        if route.name:
            if route.name in self.by_name:
                raise ValueError(f"duplicate route name {route.name!r}")
            self.by_name[route.name] = route
        if route.cors is not None:
            self.cors = True
        if route.networks is not None or route.plain_http is not None:
            self.bars = True
        if route._gateway is not None:
            self.gateways = True
        self.sole_gateway = None
        if route.dynamic:
            self._index(route)
            self.dynamic.append(route)
            self.candidates = {}
            if route.prefix:
                return
            methods = self.dynamic_methods.setdefault(route._pattern, {})
            methods.setdefault(route.method, route)
            if route._gateway is not None and not self.static and len(self.dynamic) == 1 and self.gateway("/") is route:
                self.sole_gateway = route
        else:
            methods = self.static.setdefault(route.path, {})
            if route.method in methods:
                raise ValueError(f"duplicate route {route.method} {route.path}")
            methods[route.method] = route
            if route.method != "*":
                match = self.static_matches[route.method, route.path] = RouteMatch(route, {})
                if route.method == "GET":
                    self.static_matches.setdefault(("HEAD", route.path), match)
        self.siblings[route._pattern] = frozenset(methods).difference(("*",))

    def _index(self, route: Route) -> None:
        entry = (len(self.dynamic), route)
        begins = route._begins
        if route.prefix and begins:
            self.mounts.setdefault(begins[:-1], []).append(entry)
        self.by_prefix.setdefault(begins, []).append(entry)
        self.longest_prefix = max(self.longest_prefix, len(begins))

    def _candidates(self, path: str) -> tuple[Route, ...]:
        """The dynamic routes that may match, in registration order."""
        longest = path
        if path not in self.mounts:
            # No further than the longest prefix: a path may consist of thousands of slashes.
            end = path.rfind("/", 0, self.longest_prefix) + 1
            while (longest := path[:end]) not in self.by_prefix:
                end = path.rfind("/", 0, end - 1) + 1
        candidates = self.candidates
        if (routes := candidates.get(longest)) is None:
            routes = candidates[longest] = self._put_together(longest)
        return routes

    def _put_together(self, longest: str) -> tuple[Route, ...]:
        found = [*self.by_prefix[""], *self.mounts.get(longest, ())]
        end = longest.find("/") + 1
        while end:
            found += self.by_prefix.get(longest[:end], ())
            end = longest.find("/", end) + 1
        return tuple(route for _, route in sorted(found, key=_place))

    def __iter__(self) -> Iterator[Route]:
        for methods in self.static.values():
            yield from methods.values()
        yield from self.dynamic

    def __len__(self) -> int:
        return sum(len(m) for m in self.static.values()) + len(self.dynamic)

    def resolve(self, method: str, path: str) -> RouteMatch:
        """The match, which may be shared with other requests: read it only."""
        match = self.static_matches.get((method, path))
        if match is not None:
            return match
        allowed: set[str] = set()
        methods = self.static.get(path)
        if methods is not None:
            if (route := methods.get("*")) is not None:
                return self._match(route, {})
            allowed.update(methods)
        # Dynamic routes are tried in registration order, one at a time; the
        # routes of the same pattern are consulted only once the walked route
        # itself serves the request (so a pattern never jumps ahead of another).
        for route in self._candidates(path):
            params = route.match(path)
            if params is None:
                continue
            if route.method == method:
                return self._match(route, params)
            if route.method == "*" or (method == "HEAD" and route.method == "GET"):
                if route.prefix:  # a file tree: one route per prefix
                    return RouteMatch(route, params)
                # Same precedence as on static paths: the method, then GET for HEAD, then "*".
                picked = _pick(self.dynamic_methods[route._pattern], method) or route
                if picked is not route and type(route).match is not Route.match:
                    # Routes of one class can still match different paths.
                    if (own := picked.match(path)) is None:
                        picked = route
                    else:
                        params = own
                return self._match(picked, params)
            allowed.add(route.method)
        return RouteMatch(None, {}, frozenset(allowed))

    def gateway(self, path: str) -> Route | None:
        """The route of a gateway for ``path`` and any method, if that can be told at once; else :meth:`resolve` it."""
        # A gateway looks where such slashes lead: Gateway.__call__()
        if path in self.static or _ENCODED_SLASH in path or "//" in path:
            return None
        candidates = self._candidates(path)
        if not candidates:
            return None
        route = candidates[0]
        if (
            route._gateway is not None
            and route._rest is not None
            and route.method == "*"
            and path.startswith(route._begins)
            and "\n" not in path
            and len(self.dynamic_methods[route._pattern]) == 1
        ):
            return route
        return None

    def _match(self, route: Route, params: dict[str, str]) -> RouteMatch:
        """A match; a ``*`` route (a view) also gets the methods of the other routes on its path (for 405s)."""
        if route.method != "*":
            return RouteMatch(route, params)
        return RouteMatch(route, params, self.siblings.get(route._pattern, frozenset()))


class Router:
    """Resolves requests to routes. Static paths are O(1) dict lookups; of the dynamic patterns, only
    those are tried whose text up to the last ``/`` before the first parameter begins the path.

    The routes of one path (a static path, or one dynamic pattern) resolve
    as: the request method, then GET for HEAD, then ``*``. Dynamic patterns
    are tried in registration order; a pattern's other routes are consulted
    once one of its routes serves the request.

    The routes are fixed once the server started. With ``runtime_routes=True``
    they can still change then: see :meth:`update_routes`.
    """

    __slots__ = ("_check", "_frozen", "_lock", "_runtime_routes", "_table")

    def __init__(self, *, runtime_routes: bool = False) -> None:
        if not isinstance(runtime_routes, bool):
            raise TypeError(f"runtime_routes must be a bool, got {type(runtime_routes).__name__}")
        self._table = _RouteTable()
        self._frozen = False
        self._runtime_routes = runtime_routes
        #: Serializes the updates of a started router. Requests take no lock: they read ``_table`` once.
        self._lock = threading.Lock()
        #: Set by the running server: refuses routes that it cannot serve (``_check_routes``).
        self._check: Callable[[Iterable[Route]], None] | None = None

    @property
    def runtime_routes(self) -> bool:
        """Whether routes can be added and removed while the server runs."""
        return self._runtime_routes

    def add(self, route: Route) -> Route:
        with self._lock:
            if not self._frozen:
                self._table.add(route)
                return route
        self._apply((route,), ())
        return route

    def update_routes(self) -> RouteUpdate:
        """Collect routes to add and remove, and publish them in one step: see :class:`RouteUpdate`."""
        self._check_open()
        return RouteUpdate(self)

    def _check_open(self) -> None:
        if self._frozen and not self._runtime_routes:
            raise RuntimeError(
                "routes cannot be added or removed after the server started; Application(runtime_routes=True) allows it"
            )

    def _apply(self, added: Collection[Route], removed: Collection[Route]) -> None:
        """Publish a table without ``removed`` and with ``added``, or raise and change nothing."""
        with self._lock:
            self._check_open()
            current = self._table
            gone = {id(route) for route in removed}
            table = _RouteTable()
            for route in current:
                if id(route) in gone:
                    gone.discard(id(route))
                else:
                    table.add(route)
            if gone:
                missing = ", ".join(f"{r.method} {r._label}" for r in removed if id(r) in gone)
                raise ValueError(f"cannot remove routes that are not registered: {missing}")
            for route in added:
                table.add(route)
            if self._check is not None:
                self._check(added)
            self._table = table
        if self._frozen:
            log.debug("Routes updated: %d added, %d removed, %d in total", len(added), len(removed), len(table))

    def add_route(
        self,
        method: str,
        path: str,
        handler: Handler,
        *,
        name: str | None = None,
        **options: Unpack[RouteOptions],
    ) -> Route:
        return self.add(_route(method, path, handler, name, options))

    def add_view(
        self,
        path: str,
        view: type[View],
        *,
        name: str | None = None,
        **options: Unpack[RouteOptions],
    ) -> Route:
        """Route every method at ``path`` to a :class:`~wirehawk.web.AsyncView` or :class:`~wirehawk.web.SyncView`.

        The view answers 405 itself for methods it does not implement.
        """
        # An AsyncView (an AsyncRouteHandler) or a SyncView: _check_view() verifies it.
        return self.add(_route("*", path, cast("Handler", view), name, options))

    def freeze(self) -> None:
        self._frozen = True

    def __iter__(self) -> Iterator[Route]:
        return iter(self._table)

    def __len__(self) -> int:
        return len(self._table)

    def named(self, name: str) -> Route:
        return self._table.by_name[name]

    def resolve(self, method: str, path: str) -> RouteMatch:
        match = self._table.resolve(method, path)
        return replace(match, params=dict(match.params))  # the table's own is shared by all requests


_place = operator.itemgetter(0)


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
    body_total_timeout: float | None = None
    body: BodyDelivery = BodyDelivery.STREAM
    write_timeout: float | None = None
    cors: CORSConfig | None = None
    permissions: Collection[str] = ()
    networks: NetworksOption = None
    plain_http: PlainHTTPOption | None = None
    signed: SignedLinks | SignedRequests | None = None
    auth_policy: AuthPolicy = AuthPolicy.REQUIRED
    cross_site: CrossSite = CrossSite.CHECK
    auth: AuthConfig[Any] | None = None
    rate_limit: RateLimitOption | DefaultLimit = DefaultLimit.APPLICATION

    def __post_init__(self) -> None:
        object.__setattr__(self, "method", _route_method(self.method))

    def _options(self) -> RouteOptions:
        return cast("RouteOptions", {name: getattr(self, name) for name in _ROUTE_OPTIONS})


def _check_path(path: object) -> None:
    """Fail at decoration time on a non-``str`` path (e.g. aiohttp-style ``app.get(KEY)``)."""
    if not isinstance(path, str):
        raise TypeError(
            f"route path must be a str, not {type(path).__name__}; to read application state use app.state.get(key)"
        )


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
        **options: Unpack[RouteOptions],
    ) -> None: ...

    def _options(self, options: RouteOptions) -> RouteOptions:
        """The options of a route: those given for it, and the defaults of a table for the others."""
        return {**options}

    def route[H: Handler](
        self, method: str, path: str, *, name: str | None = None, **options: Unpack[RouteOptions]
    ) -> Callable[[H], H]:
        """Register a handler.

        ``max_body_size`` caps its request bodies (0 = unlimited),
        ``body_read_timeout`` and ``write_timeout`` (seconds) bound a client
        that stops sending the body or taking the response, and
        ``body_total_timeout`` one that sends it too slowly. ``None``: the
        server's values. With ``body=BodyDelivery.COMPLETE``, the handler
        starts once the whole body is there, and no thread waits for it.
        ``cors`` replaces the application's
        :class:`~wirehawk.web.CORSConfig`. With an
        :class:`~wirehawk.web.AuthConfig`, ``permissions`` are what the caller
        must have. A route with ``auth_policy=AuthPolicy.PUBLIC`` needs no
        credentials, and ``AuthPolicy.OPTIONAL`` verifies them without
        requiring them: the handler decides (:meth:`AuthConfig.identity`).
        ``auth`` replaces the application's ``auth`` config: only this one is
        asked then.
        ``networks`` refuses clients whose :attr:`Request.client_ip` is in none
        of them, whatever the ``auth_policy``. A :class:`~wirehawk.web.NetworkList` can
        change at runtime. ``None``: the application's ``networks``.
        ``plain_http`` says what becomes of requests that come without TLS: a
        :class:`~wirehawk.web.PlainHTTP`, or the networks whose clients may do that while
        others are redirected. ``None``: the application's ``plain_http``.
        ``signed`` requires a valid link of these
        :class:`~wirehawk.web.SignedLinks` as well (``GET`` and ``HEAD`` only), or
        a body signed as :class:`~wirehawk.web.SignedRequests` say: the handler then
        starts once it is there.
        With a :class:`~wirehawk.web.CrossSiteConfig`, ``cross_site=CrossSite.ALLOW``
        accepts the requests of other sites.
        ``rate_limit`` is a :class:`~wirehawk.web.RateLimit`, :class:`~wirehawk.web.RateLimitTiers`
        or several of them: routes with the same object share its count. It replaces the
        application's, ``None`` with no limit.

        On a :class:`RouteTableDef`, an option that isn't given is that of the table, and
        ``permissions`` add to those of the table.
        """
        _check_path(path)
        _check_known(options)
        resolved = self._options(options)
        _check_route_options(resolved, method)

        def decorator(handler: H) -> H:
            self._register(method, path, handler, name, **resolved)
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
        self, path: str, *, name: str | None = None, **options: Unpack[AccessOptions]
    ) -> Callable[[H], H]:
        """Route for WebSocket handlers (GET upgrades and HTTP/2-3 extended CONNECT).

        ``permissions``, ``networks``, ``plain_http``, ``auth_policy``, ``auth`` and ``rate_limit`` as in
        :meth:`route`, but a handshake without TLS is never redirected, only refused: a refusal
        answers the handshake. Of the defaults of a :class:`RouteTableDef`, those for the body and the response
        don't apply.
        """
        _check_path(path)
        _check_known(options, _ACCESS_OPTIONS)
        access = self._websocket_options(options)
        _check_route_options(access, "GET")

        def decorator(handler: H) -> H:
            self._register("GET", path, handler, name, **access)
            # A tunnel: never body-capped.
            self._register("CONNECT", path, handler, None, **access)
            return handler

        return decorator

    def _websocket_options(self, options: AccessOptions) -> RouteOptions:
        return cast("RouteOptions", {**options})


def _check_route_options(options: RouteOptions, method: str) -> None:
    """Refuse options at the decorator, where the mistake is, not when the handler follows. Parses networks."""
    max_body_size = options.get("max_body_size")
    _check_options(
        max_body_size,
        options.get("body_read_timeout"),
        options.get("body_total_timeout"),
        options.get("write_timeout"),
        options.get("cors"),
    )
    check_access(options.get("permissions", ()), options.get("auth_policy", AuthPolicy.REQUIRED))
    check_auth(options.get("auth"))
    _check_rate_limit(options.get("rate_limit"))
    if "networks" in options:
        options["networks"] = check_networks(options["networks"])
    if "plain_http" in options:
        options["plain_http"] = check_route_plain_http(options["plain_http"])
    _check_signed(options.get("signed"), method, max_body_size)
    check_route_cross_site(options.get("cross_site", CrossSite.CHECK))
    _check_body_delivery(options.get("body", BodyDelivery.STREAM), method, max_body_size)


class RouteMethods(RouteDecorators):
    """What :class:`~wirehawk.web.Application`, :class:`RouteUpdate` and :class:`RouteTableDef` register routes with."""

    __slots__ = ()

    @abstractmethod
    def _add(self, route: Route) -> Route: ...

    def add_route(
        self,
        method: str,
        path: str,
        handler: Handler,
        *,
        name: str | None = None,
        **options: Unpack[RouteOptions],
    ) -> Route:
        """Register ``handler``; ``max_body_size`` caps the route's request bodies.

        ``None`` (the default) keeps the server's ``ServerLimits.max_body_size``;
        0 means unlimited. The cap may be higher or lower than the server's.

        ``body_read_timeout`` and ``write_timeout`` (seconds) replace the
        server's ``ServerTimeouts.body_read`` and ``ServerTimeouts.write`` for
        the route; a request or response may set its own
        (:meth:`Request.set_body_read_timeout`, :attr:`StreamResponse.write_timeout`).

        ``body_total_timeout`` (seconds) replaces ``ServerTimeouts.body_total``:
        how long a body may take to arrive, however steadily it does
        (:meth:`Request.set_body_total_timeout`).

        ``body=BodyDelivery.COMPLETE`` starts the handler once the whole body
        is in memory, so that no thread waits for a slow upload.

        ``cors`` replaces the application's ``cors`` for the route.

        If the application has an ``auth`` config, ``permissions`` are what
        the caller must have. A route with ``auth_policy=AuthPolicy.PUBLIC``
        needs no credentials, and ``AuthPolicy.OPTIONAL`` verifies them without
        requiring them: the handler decides, see :meth:`AuthConfig.identity`.
        ``auth`` replaces the application's config: only this one is asked then.

        ``networks``: only clients whose :attr:`Request.client_ip` is in one of
        them may call the route, whatever its ``auth_policy``. A :class:`NetworkList` can
        change at runtime. ``None``: the application's ``networks``.

        ``plain_http``: what becomes of requests that come without TLS, a
        :class:`PlainHTTP`. With networks instead, only clients in one of them may
        do that, and others are redirected; over HTTPS everybody may call the
        route. ``None``: the application's ``plain_http``.

        ``signed`` also requires a valid link of these
        :class:`~wirehawk.web.SignedLinks`, on public routes too: without
        one, the answer is 403 and the handler doesn't run. It is for ``GET``,
        ``HEAD`` and views without other methods. With
        :class:`~wirehawk.web.SignedRequests`, it requires that the sender signed the
        body. The handler starts once the whole body is there.

        If the application has a ``cross_site`` config, a route with
        ``cross_site=CrossSite.ALLOW`` accepts the requests of other sites.

        ``rate_limit`` is a :class:`~wirehawk.web.RateLimit` (how often the route may be called),
        :class:`~wirehawk.web.RateLimitTiers` (that by caller) or a collection of them. Routes
        with the same object share its count. It replaces the application's ``rate_limit``, ``None`` with no limit.
        """
        return self._add(_route(method, path, handler, name, self._options(options)))

    def add_view(
        self,
        path: str,
        view: type[View],
        *,
        name: str | None = None,
        **options: Unpack[RouteOptions],
    ) -> Route:
        """Route every method at ``path`` to a :class:`~wirehawk.web.AsyncView` or :class:`~wirehawk.web.SyncView`."""
        # An AsyncView (an AsyncRouteHandler) or a SyncView: _check_view() verifies it.
        return self._add(_route("*", path, cast("Handler", view), name, self._options(options)))

    def add_routes(self, routes: Iterable[RouteDef | Route]) -> None:
        """Register the routes of a :class:`RouteTableDef`, or any others."""
        for r in routes:
            self._add(r if isinstance(r, Route) else _route(r.method, r.path, r.handler, r.name, r._options()))

    def _register(
        self,
        method: str,
        path: str,
        handler: Handler,
        name: str | None,
        **options: Unpack[RouteOptions],
    ) -> None:
        self._add(_route(method, path, handler, name, options))

    def add_static(
        self,
        prefix: str,
        directory: str | Path,
        *,
        name: str | None = None,
        show_hidden: bool = False,
        follow_symlinks: bool = False,
        index: str | None = "index.html",
        chunk_size: int | None = None,
        cache_control: str | None = None,
        content_types: Mapping[str, str] | None = None,
        precompressed: Sequence[str] = (),
        **options: Unpack[StaticOptions],
    ) -> Route:
        """Serve files below ``directory`` at ``prefix/...`` (options: see :class:`StaticFiles`).

        ``write_timeout``, ``cors``, ``permissions``, ``networks``, ``plain_http``, ``signed``,
        ``auth_policy``, ``auth`` and ``rate_limit`` as in :meth:`add_route`, but not ``AuthPolicy.OPTIONAL``: no
        handler of yours would decide about a request without a principal.
        """
        _check_known(options, _STATIC_OPTIONS)
        given = self._static_options(options)
        if given.get("auth_policy") is AuthPolicy.OPTIONAL:
            raise ValueError(
                "files cannot have AuthPolicy.OPTIONAL: no handler decides about requests without a principal; "
                "pass AuthPolicy.PUBLIC or AuthPolicy.REQUIRED"
            )
        from .static import StaticFiles  # import cycle

        files = StaticFiles(
            Path(directory),
            show_hidden=show_hidden,
            follow_symlinks=follow_symlinks,
            index=index,
            chunk_size=chunk_size,
            cache_control=cache_control,
            content_types=content_types,
            precompressed=precompressed,
        )
        return self._add(Route("GET", "/" + prefix.strip("/"), files, name, prefix=True, **given))

    def _static_options(self, options: StaticOptions) -> RouteOptions:
        return cast("RouteOptions", {**options})


#: The options of a table that its WebSocket routes and its files also get.
_TABLE_WEBSOCKET = _ACCESS_OPTIONS | {"cors", "cross_site"}
_TABLE_STATIC = _STATIC_OPTIONS | {"cross_site"}


class RouteTableDef(RouteMethods):
    """Routes to register together, with options that they share.

    >>> admin = RouteTableDef(auth=AuthConfig(...), networks=["10.0.0.0/8"])
    >>> @admin.get("/admin/clients")
    ... async def clients(request): ...
    >>> app.add_routes(admin)

    Every option of :meth:`route` can be given for the table: it is the default
    of the routes registered with it, and a route's own value replaces it, also
    a ``None``. Only ``permissions`` add up: a route needs those of the table and
    its own. Register one that needs less outside the table. With ``auth``, only
    that config is asked for these routes, never the application's. ``auth_policy``
    stays ``AuthPolicy.REQUIRED`` unless the table or the route says otherwise.

    It has the decorators and the methods of an application (``add_route()``,
    ``add_view()``, ``add_static()``). They check the options at once, and nothing
    is served before ``app.add_routes()``. Changes after that have no effect.
    """

    __slots__ = ("_defaults", "routes")

    def __init__(self, routes: Iterable[RouteDef | Route] = (), **options: Unpack[RouteOptions]) -> None:
        _check_known(options)
        #: In the order of their registration. To read: a route put here directly gets no option of the table.
        self.routes: list[Route] = []
        self._defaults: RouteOptions = {}
        self.add_routes(routes)
        if self.routes and options:
            raise ValueError(_NO_DEFAULTS)
        policy = options.get("auth_policy", AuthPolicy.REQUIRED)
        permissions = check_access(options.get("permissions", ()), AuthPolicy.REQUIRED)
        if permissions and (policy is AuthPolicy.PUBLIC or policy is AuthPolicy.OPTIONAL):
            raise ValueError("a RouteTableDef with permissions needs AuthPolicy.REQUIRED: they apply to all its routes")
        # The method is not known yet: each route checks how the options fit it.
        _check_route_options(options, "GET")
        if "permissions" in options:
            options["permissions"] = permissions
        self._defaults = options

    def _options(self, options: RouteOptions) -> RouteOptions:
        return cast("RouteOptions", self._merged(self._defaults, options))

    def _merged(self, defaults: Mapping[str, object], options: Mapping[str, object]) -> dict[str, object]:
        """What a route gets: its own ``options`` in place of the ``defaults``, but the ``permissions`` of both."""
        merged = {**defaults, **options}
        shared = self._defaults.get("permissions")
        if shared:
            policy = merged.get("auth_policy", AuthPolicy.REQUIRED)
            if policy is AuthPolicy.PUBLIC or policy is AuthPolicy.OPTIONAL:
                raise ValueError(
                    f"a route with AuthPolicy.{policy.name} cannot have permissions, and those of the table "
                    f"({', '.join(sorted(shared))}) apply to all its routes: register it outside the table"
                )
            merged["permissions"] = check_access(options.get("permissions", ()), AuthPolicy.REQUIRED) | frozenset(
                shared
            )
        return merged

    def _websocket_options(self, options: AccessOptions) -> RouteOptions:
        if self._defaults.get("signed") is not None:
            raise ValueError(
                "a table with signed= cannot have WebSocket routes: they take no signature, and would be open "
                "without one. Register them in another table or with the application"
            )
        return cast("RouteOptions", self._merged(_only(self._defaults, _TABLE_WEBSOCKET), options))

    def _static_options(self, options: StaticOptions) -> RouteOptions:
        return cast("RouteOptions", self._merged(_only(self._defaults, _TABLE_STATIC), options))

    def _add(self, route: Route) -> Route:
        self.routes.append(route)
        return route

    def add_routes(self, routes: Iterable[RouteDef | Route]) -> None:
        """Add the routes of another table. Only without options: they have their own already."""
        routes = tuple(routes)
        if routes and self._defaults:
            raise ValueError(_NO_DEFAULTS)
        super().add_routes(routes)

    def __iter__(self) -> Iterator[Route]:
        return iter(self.routes)

    def __len__(self) -> int:
        return len(self.routes)


_NO_DEFAULTS = (
    "the options of a RouteTableDef are for the routes registered with it: routes made elsewhere have their own, and "
    "would not get them. Register them with its decorators or add_route(), or add them to the application"
)


def _only(options: RouteOptions, names: Collection[str]) -> dict[str, object]:
    return {name: value for name, value in options.items() if name in names}


class RouteUpdate(RouteMethods):
    """Routes to add and remove in one step (:meth:`Application.update_routes`).

    >>> with app.update_routes() as update:
    ...     update.remove(old)
    ...     update.add_route("GET", "/api/lights", lights)
    ...     update.add_static("/local", "/config/www")

    Nothing changes until the ``with`` block ends. Then the removals and the
    additions are checked together, as at a server start, and published at
    once: a request sees all of them or none. If the block raises, or a
    route is refused (a duplicate path or name, a route to remove that is
    not registered, an ``async def`` handler in threaded mode, ``permissions``
    where the config asked for the route has no ``authorize``, ``AuthPolicy.OPTIONAL``
    where it has no ``identify``, a config of the route's own with ``identify`` but no
    ``login_protection`` of the application, or with ``async def`` functions in
    threaded mode), the routes stay as they were.

    Removals come first, so one update can replace a route by another with
    the same method and path, or the same name. Requests that already run
    keep their route and finish with it. Added routes come after the
    existing ones in the order in which dynamic patterns are tried.

    The same in blocking and ``asyncio`` code, from any thread: publishing
    is synchronous and can wait for another update. An update is used once.
    """

    __slots__ = ("_added", "_done", "_removed", "_router")

    def __init__(self, router: Router) -> None:
        self._router = router
        self._added: list[Route] = []
        self._removed: list[Route] = []
        self._done = False

    @property
    def added(self) -> tuple[Route, ...]:
        """The routes this update adds, in order (also those of decorators such as ``@update.get``)."""
        return tuple(self._added)

    @property
    def removed(self) -> tuple[Route, ...]:
        """The routes this update removes."""
        return tuple(self._removed)

    def _add(self, route: Route) -> Route:
        self._check_pending()
        self._added.append(route)
        return route

    def remove(self, route: Route) -> None:
        """Remove ``route``: the object that ``add_route`` returned, or ``app.router.named(name)``."""
        self._check_pending()
        if not isinstance(route, Route):
            raise TypeError(f"route must be a Route, got {type(route).__name__}")
        if any(route is other for other in self._removed):
            raise ValueError(f"this update removes the route already: {route.method} {route._label}")
        self._removed.append(route)

    def _check_pending(self) -> None:
        if self._done:
            raise RuntimeError("this route update is over; start another with update_routes()")

    def __enter__(self) -> Self:
        self._check_pending()
        return self

    def __exit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None
    ) -> None:
        self._check_pending()
        self._done = True
        if exc_type is None:
            self._router._apply(self._added, self._removed)
