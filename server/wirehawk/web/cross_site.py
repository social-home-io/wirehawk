"""Refuses requests that other sites make a browser send, by what the browser says about their origin."""

from __future__ import annotations

import logging
from collections.abc import Collection
from dataclasses import dataclass
from enum import StrEnum
from typing import TYPE_CHECKING

from .cors import _origin, _strings
from .exceptions import HTTPBadRequest

if TYPE_CHECKING:
    from .request import Request

__all__ = ["CrossSite", "CrossSiteConfig"]

log = logging.getLogger("wirehawk.web")

#: Those that change nothing (RFC 9110 9.2.1), and tunnels: no page can ask for one but a WebSocket,
#: which is a GET over HTTP/1.1 and has its own check (``WebSocketConfig.allowed_origins``).
_UNCHECKED = frozenset({"GET", "HEAD", "OPTIONS", "TRACE", "CONNECT"})
#: ``Sec-Fetch-Site`` of a request from a page of the same origin, and of one that the user made.
_OWN = (["same-origin"], ["none"])


class CrossSite(StrEnum):
    """What a route does about requests from other sites, if the application has a :class:`CrossSiteConfig`."""

    #: Refuse them as the application's config says.
    CHECK = "check"
    #: Accept them: for webhooks and forms of other sites, with a check of its own.
    ALLOW = "allow"


@dataclass(frozen=True, slots=True, kw_only=True)
class CrossSiteConfig:
    """Refuses requests that other sites make a browser send (``Application(cross_site=...)``).

    A browser adds the user's cookies to such requests and sends them from the
    user's network. The server answers them with a 403 before middlewares, logins
    and handlers. It goes by ``Sec-Fetch-Site`` and ``Origin``, which
    browsers send and pages can't change:

    - ``GET``, ``HEAD``, ``OPTIONS`` and ``TRACE`` pass: they must not change anything.
      So does ``CONNECT``, the handshake of a WebSocket over HTTP/2 and HTTP/3.
    - Requests of the same origin, and those with neither header, pass. The
      latter don't come from a current browser.
    - Others need an ``Origin`` that is :attr:`Request.public_origin` or one of :attr:`trusted_origins`.

    Set ``ServerConfig.public_origin``. Without it, the client's ``Host`` decides what the server's own
    origin is, and over plain HTTP a site whose name resolves to the server passes (DNS rebinding).

    Other clients send what they like, so this replaces no login.
    """

    #: Origins besides the server's own whose pages may send any request, such as
    #: ``"https://admin.example"``. Normalized (lower case, IDNA, no default port).
    trusted_origins: Collection[str] = ()

    def __post_init__(self) -> None:
        name = "trusted_origins"
        origins = dict.fromkeys(_origin(name, origin) for origin in _strings(name, self.trusted_origins))
        object.__setattr__(self, name, tuple(origins))  # an own copy: the caller's list may change later

    def _allows(self, request: Request, *, report_only: bool = False) -> bool:
        if self._is_allowed(request):
            return True
        if log.isEnabledFor(logging.DEBUG):
            log.debug(
                "%s cross-site %r%s: Sec-Fetch-Site %r, Origin %r",
                "Served" if report_only else "Refused",
                request.method,
                " (report_only)" if report_only else "",
                request.headers.get_all("sec-fetch-site"),
                request.headers.get_all("origin"),
            )
        return False

    def _is_allowed(self, request: Request) -> bool:
        if request.method in _UNCHECKED:
            return True
        headers = request.headers
        site, origins = headers.get_all("sec-fetch-site"), headers.get_all("origin")
        if site in _OWN or not (site or origins):
            return True
        if len(origins) != 1:
            return False
        if origins[0] in self.trusted_origins:
            return True
        try:
            return origins[0] == request.public_origin
        except HTTPBadRequest:  # an invalid Host or ambiguous proxy headers: nothing to compare with
            return False


def check_cross_site(config: object) -> None:
    """Validate the application's ``cross_site`` option (``None``: not set)."""
    if config is not None and not isinstance(config, CrossSiteConfig):
        raise TypeError(f"cross_site must be a CrossSiteConfig or None, not {type(config).__name__}")


def check_route_cross_site(policy: object) -> None:
    """Validate the ``cross_site`` option of a route."""
    if not isinstance(policy, CrossSite):
        raise TypeError(f"cross_site must be a CrossSite, not {type(policy).__name__}")
