"""HTTP beside HTTPS: which routes answer over plain HTTP, and where the others send the client."""

from __future__ import annotations

import logging
from collections.abc import Collection
from enum import StrEnum
from ipaddress import IPv4Network, IPv6Network
from typing import TYPE_CHECKING, TypeAlias

from wirehawk import _core
from wirehawk.exceptions import InvalidRequestError
from wirehawk.http import URL

from ._error_log import ERROR_INTERVAL, _ErrorRateLimit
from ._forwarded import PLAIN_HOST, forwarded_host, forwarded_scheme
from .auth import CheckedNetworks, NetworkList, parse_networks
from .exceptions import HTTPBadRequest
from .listener import ListenerKind
from .response import Response
from .websocket import WebSocketHandshake

if TYPE_CHECKING:
    from .config import ServerConfig
    from .request import Request

__all__ = ["PlainHTTP"]

log = logging.getLogger("wirehawk.web")

HTTPS_PORT = 443
_NO_STORE = {"Cache-Control": "no-store"}


class PlainHTTP(StrEnum):
    """What becomes of a request that came over plain HTTP (``plain_http`` of routes and applications)."""

    #: It is served, as over HTTPS.
    ALLOW = "allow"
    #: ``GET`` and ``HEAD`` are sent to the same URL over HTTPS (307). Other methods and WebSocket
    #: handshakes get a 403: what they carry has crossed the network already, and no client should
    #: get used to that.
    REDIRECT = "redirect"


#: What the ``plain_http`` options take besides ``None``. With networks, only their clients may use plain HTTP.
PlainHTTPOption: TypeAlias = PlainHTTP | NetworkList | Collection[str | IPv4Network | IPv6Network]
#: The same once checked.
CheckedPlainHTTP: TypeAlias = PlainHTTP | CheckedNetworks


def check_plain_http(option: object) -> CheckedPlainHTTP:
    """Validate a ``plain_http`` option; returns fixed networks parsed."""
    if isinstance(option, PlainHTTP):
        return option
    # A PlainHTTP is a string as well: a plain one must not pass as a collection of networks.
    if isinstance(option, (str, bytes)) or not isinstance(option, (NetworkList, Collection)):
        raise TypeError(
            f"plain_http must be a PlainHTTP, a NetworkList or a collection of networks, not {type(option).__name__}"
        )
    if isinstance(option, NetworkList):
        return option
    if not option:
        raise ValueError("plain_http without networks: for no client at all, use PlainHTTP.REDIRECT")
    return parse_networks("plain_http", option)


def check_route_plain_http(option: object) -> CheckedPlainHTTP | None:
    """The same for a route, where ``None`` stands for the application's."""
    return None if option is None else check_plain_http(option)


class ToHTTPS:
    """Tells the plain HTTP requests of one server, and sends their clients to HTTPS."""

    __slots__ = ("_config", "_origin", "_silent_proxies", "_unlisted_proxies", "port")

    def __init__(self, config: ServerConfig) -> None:
        self._config = config
        origin = config.public_origin
        self._origin = origin if origin is not None and origin.startswith("https:") else None
        #: The port clients use for HTTPS. The server sets that of its listener once it is bound.
        self.port = config.https_port or HTTPS_PORT
        self._silent_proxies = _ErrorRateLimit(ERROR_INTERVAL)
        self._unlisted_proxies = _ErrorRateLimit(ERROR_INTERVAL)

    @property
    def target(self) -> str:
        """Where clients are sent, for the log."""
        return self._origin or f"HTTPS on port {self.port}"

    def is_plain(self, request: Request) -> bool:
        """Whether the client sent ``request`` over plain HTTP, to this server or to a trusted proxy."""
        if self._config._trusted:
            believed, protos, _ = self._forwarded(request)
            if believed and protos:
                return forwarded_scheme(protos) != "https"
        # Behind a Unix domain socket or an adopted connection is a program that this server
        # trusts with its requests, not the network.
        return request.scheme != "https" and request.listener.kind is ListenerKind.IP

    def answer(self, request: Request) -> Response:
        """What a plain HTTP request gets that isn't served."""
        proxied, hosts = False, list[str]()
        if self._config._trusted:
            proxied, protos, hosts = self._forwarded(request)
            if proxied and forwarded_scheme(protos) is None:
                self._warn_silent(request)
        if not proxied and request._channel.exchange.has_forwarding_headers:
            self._warn_unlisted(request)
        if request.method not in ("GET", "HEAD") or WebSocketHandshake.is_opening(request):
            return Response(status=403, text="403: this needs HTTPS", headers=_NO_STORE)
        try:
            location = self._location(request, proxied, hosts)
        except HTTPBadRequest as exc:
            return Response(status=400, body=exc.body, headers={**exc.headers, **_NO_STORE})
        # Not a permanent one, and not to keep: the route may be opened for plain HTTP later.
        return Response(status=307, headers={"Location": location, **_NO_STORE})

    def _location(self, request: Request, proxied: bool, hosts: list[str]) -> str:
        if self._origin is not None:
            return self._origin + request.path_qs
        authority = request.host
        if hosts:
            forwarded = forwarded_host(hosts)
            if forwarded is None:
                raise HTTPBadRequest(text="invalid X-Forwarded-Host")
            authority = forwarded
        if PLAIN_HOST.fullmatch(authority):  # nearly all: the parser would only change letter case
            host = authority.partition(":")[0].lower()
        else:
            try:
                host = URL._for_request("http", authority, "/").host
            except InvalidRequestError as exc:
                raise HTTPBadRequest(text="invalid Host or request target") from exc
            if not host:  # HTTP/1.0, or an empty Host
                raise HTTPBadRequest(text="no Host")
            if ":" in host:
                host = f"[{host}]"
        # The clients of a proxy don't see the ports of this server.
        port = self.port if not proxied else self._config.https_port or HTTPS_PORT
        return f"https://{host}{'' if port == HTTPS_PORT else f':{port}'}{request.path_qs}"

    def _forwarded(self, request: Request) -> tuple[bool, list[str], list[str]]:
        """Whether a trusted proxy sent ``request``, and its ``X-Forwarded-Proto`` and ``X-Forwarded-Host``."""
        config = self._config
        peer, hops = request._channel.exchange.remote[0], config.proxy_hops
        _, passed, believed, _, protos, hosts = _core.scan_forwarded(
            request.headers.raw(), peer, config._trusted, hops, False
        )
        if not believed:
            return False, [], []
        if hops is not None and passed < hops:  # past the outermost proxy, which replaces what clients send
            return True, [], []
        return True, protos, hosts

    def _warn_silent(self, request: Request) -> None:
        if (suppressed := self._silent_proxies.due()) is not None:
            # Nothing the client chose: header fields can hold addresses and secrets.
            log.warning(
                "Took a request from the trusted proxy %s for plain HTTP, as it has no X-Forwarded-Proto that counts, "
                "and didn't serve it (plain_http). If the proxy ends TLS, its clients are redirected in circles: let "
                "it set the header to the one scheme they use%s",
                request._channel.exchange.remote[0],
                f" ({suppressed} more suppressed)" if suppressed else "",
            )

    def _warn_unlisted(self, request: Request) -> None:
        if (suppressed := self._unlisted_proxies.due()) is not None:
            log.warning(
                "Didn't serve a request from %s, as it came over plain HTTP (plain_http). It has forwarding headers, "
                "but that peer is not in trusted_proxies. If it is a reverse proxy that ends TLS, its clients are "
                "redirected in circles: add it to ServerConfig.trusted_proxies%s",
                request._channel.exchange.remote[0],
                f" ({suppressed} more suppressed)" if suppressed else "",
            )
