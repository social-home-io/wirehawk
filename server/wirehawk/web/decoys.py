"""Paths that only scanners ask for: :meth:`Application.add_decoys`."""

from __future__ import annotations

from collections.abc import Iterable
from typing import TYPE_CHECKING

from ._error_log import ERROR_INTERVAL, _ErrorRateLimit
from .routing import _PARAM, Route
from .security import SecurityEventKind, SecurityEventOutcome, SecurityEventReason, emit
from .throttle import BanList, _is_proxy, _strike

if TYPE_CHECKING:
    from .request import Request

#: Every browser sends the last one, whatever a page does. The others are for programs that leave it out.
_OF_BROWSERS = ("Sec-Fetch-Site", "Origin", "Referer", "Accept-Language")


class Decoys:
    """The decoys of an application and where each counts. Only asked where no route matches."""

    __slots__ = ("bans", "errors")

    def __init__(self) -> None:
        self.bans: dict[str, BanList] = {}
        self.errors = _ErrorRateLimit(ERROR_INTERVAL, source="the BanList of a decoy, request not counted")

    def add(self, paths: Iterable[str], bans: BanList) -> None:
        if isinstance(paths, (str, bytes)):
            raise TypeError(f"add_decoys() takes a list of paths, not {type(paths).__name__}")
        if not isinstance(bans, BanList):
            raise TypeError(f"bans must be a BanList, not {type(bans).__name__}")
        new = list(paths)
        for path in new:
            if not isinstance(path, str):
                raise TypeError(f"a decoy must be a str, not {type(path).__name__}")
            if not path.startswith("/"):
                raise ValueError(f"a decoy must start with '/': {path!r}")
            if _PARAM.search(path) is not None:
                raise ValueError(f"a decoy is one path, there are no patterns: {path!r}")
            if any(c in path for c in "%?#"):
                raise ValueError(f"write a decoy as request.path has it, decoded and without a query: {path!r}")
            if self.bans.get(path, bans) is not bans:
                raise ValueError(f"the decoy {path} counts for another BanList already")
        self.bans.update(dict.fromkeys(new, bans))

    def check(self, routes: Iterable[Route]) -> None:
        """Refuse decoys that a route answers: the route would, and the decoy never count."""
        answered = [
            f"{path} ({route.method} {route._label})"
            for route in routes
            for path in self.bans
            # As the router does: on a static path it doesn't ask match().
            if (route.match(path) is not None if route.dynamic else route.path == path)
        ]
        if answered:
            raise ValueError(f"decoys that a route answers: {', '.join(answered)}; leave them out of add_decoys()")

    def note(self, request: Request, path: str) -> None:
        """No route matches ``path``: count the request if it is for a decoy. Its answer is the ordinary 404."""
        bans = self.bans.get(path)
        if bans is None:
            return
        kind, denied = SecurityEventKind.DECOY, SecurityEventOutcome.DENIED
        if any(name in request.headers for name in _OF_BROWSERS):
            # Any page can hold an image with this address, and its readers must not get banned.
            emit(request, kind, denied, SecurityEventReason.FROM_BROWSER, decoy=path)
        elif _is_proxy(request.client_ip, request):  # it stands for everybody it doesn't name
            emit(request, kind, denied, SecurityEventReason.PROBED, decoy=path)
        else:
            try:
                _strike(bans, request, request.client_network, kind, SecurityEventReason.PROBED, decoy=path)
            except Exception as exc:  # a subclass of BanList: a 500 would tell the client that this is a decoy
                self.errors.report(exc)
                emit(request, kind, denied, SecurityEventReason.PROBED, decoy=path)
