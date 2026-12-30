"""What protects each route of an application: :meth:`Application.protection_report`."""

from __future__ import annotations

import json
from collections.abc import Collection, Hashable, Iterator, Set
from dataclasses import dataclass
from enum import StrEnum
from ipaddress import IPv4Network, IPv6Network
from typing import TYPE_CHECKING, Any, cast

from ._dispatch import _view_methods
from .auth import AuthConfig, AuthPolicy, CheckedNetworks, NetworkList
from .config import SecurityPolicy
from .cors import CORSConfig
from .cross_site import CrossSite, CrossSiteConfig
from .plain_http import CheckedPlainHTTP, PlainHTTP
from .rate_limit import RateLimit, RateLimitKey, RateLimitTiers
from .routing import DefaultLimit, Route
from .signed_links import SignedLinks

if TYPE_CHECKING:
    from .app import Application
    from .config import ServerConfig

__all__ = ["ProtectionReport", "RouteProtection", "SignatureKind"]


class SignatureKind(StrEnum):
    """What ``signed=`` of a route requires."""

    #: A link of :class:`SignedLinks`.
    LINK = "link"
    #: A body signed as :class:`SignedRequests` say.
    REQUEST = "request"


@dataclass(frozen=True, slots=True, kw_only=True)
class RouteProtection:
    """What the server checks before the handler of one route runs, after all defaults."""

    #: The path as registered; a file tree ends with ``/{tail}``.
    path: str
    #: ``"*"``: every method for which the path has no route of its own. A view has an entry for each
    #: method it implements.
    method: str
    #: Whether these are the files of ``add_static()``. They also answer ``HEAD``, and don't share
    #: their path with other routes: the one registered first answers.
    file_tree: bool
    #: ``PUBLIC`` also where neither the route nor the application has an ``auth`` config, as nobody then
    #: checks a login.
    auth_policy: AuthPolicy
    #: The config that is asked who makes the request: the route's, or else the application's. ``None`` on
    #: public routes.
    auth: AuthConfig[Any] | None
    #: Sorted.
    permissions: tuple[str, ...]
    #: Of the route, or else of the application. ``None``: every client. A :class:`NetworkList`
    #: is given with what it holds now.
    networks: tuple[IPv4Network | IPv6Network, ...] | None
    #: What becomes of a request over plain HTTP. Networks (as they are now): their clients may use it, others are
    #: redirected.
    plain_http: PlainHTTP | tuple[IPv4Network | IPv6Network, ...]
    #: ``None``: no signature is needed.
    signed: SignatureKind | None
    #: ``ALLOW`` also where the application has no ``cross_site`` config, or the server only reports
    #: such requests (``ServerConfig.report_only``).
    cross_site: CrossSite
    #: Of the route, or else of the application. ``None``: no CORS headers.
    cors: CORSConfig | None
    #: In bytes. ``None``: no limit, as for the tunnel (``CONNECT``) of a WebSocket.
    max_body_size: int | None
    #: Of the route, or else of the application, in the order in which they are asked. Empty: none, or the server
    #: only reports what they would refuse (``ServerConfig.report_only``).
    rate_limits: tuple[RateLimit | RateLimitTiers, ...]


@dataclass(frozen=True, slots=True, kw_only=True)
class ProtectionReport:
    """The routes of an application with what protects them, sorted by path and method.

    It can't see checks that middlewares and handlers make themselves, and doesn't
    tell which of several patterns answers a path.
    """

    routes: tuple[RouteProtection, ...]
    #: Whose pages may send any request to the routes with ``CrossSite.CHECK``, besides the server's own, sorted.
    #: ``None``: those of every site, as the application has no ``cross_site`` config or the server only reports.
    cross_site_trusted_origins: tuple[str, ...] | None
    #: Whose pages may open WebSockets, sorted. ``None``: those of every site. A handler can pass a config of its own.
    websocket_origins: tuple[str, ...] | None
    #: Whether a WebSocket handshake needs an ``Origin`` header.
    websocket_require_origin: bool

    def __iter__(self) -> Iterator[RouteProtection]:
        return iter(self.routes)

    def __len__(self) -> int:
        return len(self.routes)

    def to_json(self) -> str:
        """The report as indented JSON with a final newline: the same text for the same protection."""
        data = {
            "cross_site_trusted_origins": self.cross_site_trusted_origins,
            "websocket_origins": self.websocket_origins,
            "websocket_require_origin": self.websocket_require_origin,
            "routes": [_route_data(route) for route in self.routes],
        }
        return json.dumps(data, indent=2) + "\n"


def make_report(app: Application, config: ServerConfig) -> ProtectionReport:
    origins = config.websocket.allowed_origins
    table = app.router._table  # one state, also if the routes change meanwhile
    routes: list[RouteProtection] = []
    patterns: dict[Hashable, dict[str, Route]] = {}
    for route in table:  # in the order in which they are tried: of the same pattern and method, the first answers
        patterns.setdefault(_pattern(route), {}).setdefault(route.method, route)
    for methods in patterns.values():
        for route in methods.values():
            # File trees are tried one after the other: none goes before another for its method.
            routes += _entries(app, config, route, frozenset() if route.prefix else methods.keys() - {"*"})
    cross_site = _enforced_cross_site(app, config)
    routes.sort(key=lambda entry: (entry.path, entry.method))
    return ProtectionReport(
        routes=tuple(routes),
        cross_site_trusted_origins=None if cross_site is None else tuple(sorted(cross_site.trusted_origins)),
        websocket_origins=None if origins is None or "*" in origins else tuple(sorted(origins)),
        websocket_require_origin=bool(config.websocket.require_origin),
    )


def _enforced_cross_site(app: Application, config: ServerConfig) -> CrossSiteConfig | None:
    """The config, unless the server lets through what it would refuse."""
    return None if SecurityPolicy.CROSS_SITE in config.report_only else app.cross_site


def _pattern(route: Route) -> Hashable:
    """The same for routes that answer the same paths. Their path string alone doesn't tell that."""
    if route.dynamic and type(route).match is not Route.match:  # on a static path, match() isn't called
        return id(route)  # nobody knows what it answers
    return route._label, route.prefix, None if route.prefix else route.regex  # a file tree ignores its regex


def _entries(app: Application, config: ServerConfig, route: Route, others: Set[str]) -> Iterator[RouteProtection]:
    """``others``: the methods with a route of their own on the same pattern."""
    methods: Collection[str] = (route.method,)
    if route.method == "*" and (implemented := _view_methods(route)) is not None:
        # The routes for one method go before the view, and that for GET also answers HEAD.
        methods = implemented - others - ({"HEAD"} if "GET" in others else set())
    networks = route.networks if route.networks is not None else app.networks
    plain_http = cast("CheckedPlainHTTP", app.plain_http if route.plain_http is None else route.plain_http)
    auth = None if route.auth_policy is AuthPolicy.PUBLIC else route.auth or app.auth
    limit = config.limits.max_body_size if route.max_body_size is None else route.max_body_size
    limits = app._limits if route._limits is DefaultLimit.APPLICATION else route._limits
    if SecurityPolicy.RATE_LIMIT in config.report_only:
        limits = None
    for method in methods:
        yield RouteProtection(
            path=route._label,
            method=method,
            file_tree=route.prefix,
            auth_policy=AuthPolicy.PUBLIC if auth is None else route.auth_policy,
            auth=auth,
            permissions=tuple(sorted(route.permissions)),
            networks=None if networks is None else _networks(cast("CheckedNetworks", networks)),
            plain_http=plain_http if isinstance(plain_http, PlainHTTP) else _networks(plain_http),
            signed=_signature(route),
            cross_site=CrossSite.ALLOW if _enforced_cross_site(app, config) is None else route.cross_site,
            cors=route.cors if route.cors is not None else app.cors,
            max_body_size=None if method == "CONNECT" else limit or None,
            rate_limits=() if limits is None else (*limits.before, *limits.after),
        )


def _networks(networks: CheckedNetworks) -> tuple[IPv4Network | IPv6Network, ...]:
    current = networks.networks if isinstance(networks, NetworkList) else networks
    return tuple(sorted(current, key=lambda n: (n.version, int(n.network_address), n.prefixlen)))


def _signature(route: Route) -> SignatureKind | None:
    if route.signed is None:
        return None
    return SignatureKind.LINK if isinstance(route.signed, SignedLinks) else SignatureKind.REQUEST


def _route_data(route: RouteProtection) -> dict[str, Any]:
    cors = route.cors
    return {
        "path": route.path,
        "method": route.method,
        "file_tree": route.file_tree,
        "auth_policy": route.auth_policy,
        "auth": None if route.auth is None else [_function_name(verify) for verify in route.auth._verifiers],
        "permissions": route.permissions,
        "networks": None if route.networks is None else [str(network) for network in route.networks],
        "plain_http": route.plain_http
        if isinstance(route.plain_http, PlainHTTP)
        else [str(network) for network in route.plain_http],
        "signed": route.signed,
        "cross_site": route.cross_site,
        "cors": None if cors is None else _cors_data(cors),
        "max_body_size": route.max_body_size,
        "rate_limits": [_rate_limit_data(limit) for limit in route.rate_limits],
    }


def _rate_limit_data(limit: RateLimit | RateLimitTiers | None) -> dict[str, Any] | None:
    if limit is None:
        return None
    if isinstance(limit, RateLimitTiers):
        return {
            "tiers": [
                {
                    "networks": None if networks is None else [str(network) for network in _networks(networks)],
                    "authenticated": authenticated,
                    "limit": _rate_limit_data(own),
                }
                for networks, authenticated, own in limit._rules
            ],
            "default": _rate_limit_data(limit.default),
        }
    return {
        "limit": _function_name(limit.limit) if callable(limit.limit) else limit.limit,
        "window": limit.window,
        "key": limit.key if isinstance(limit.key, RateLimitKey) else _function_name(limit.key),
    }


def _function_name(function: Any) -> str:
    """``module.name`` of a function: the same text each time. For any other callable, that of its class."""
    named = function if hasattr(function, "__qualname__") else type(function)
    return f"{named.__module__}.{named.__qualname__}"


def _cors_data(cors: CORSConfig) -> dict[str, Any]:
    return {
        "allowed_origins": sorted(cors.allowed_origins),
        "allowed_methods": None if cors.allowed_methods is None else sorted(cors.allowed_methods),
        "allowed_headers": sorted(cors.allowed_headers),
        "expose_headers": sorted(cors.expose_headers),
        "allow_credentials": cors.allow_credentials,
    }
