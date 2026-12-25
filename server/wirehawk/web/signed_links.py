"""Links that open one resource for a limited time: :class:`SignedLinks`."""

from __future__ import annotations

import hmac
import logging
import math
import re
import time
from base64 import urlsafe_b64encode
from collections.abc import Callable
from typing import TYPE_CHECKING
from urllib.parse import parse_qsl

from wirehawk.exceptions import InvalidURL
from wirehawk.http import URL

from ._dispatch import _route_label
from .exceptions import HTTPForbidden
from .security import SecurityEventKind, SecurityEventOutcome, SecurityEventReason, emit
from .throttle import _seconds

if TYPE_CHECKING:
    from .request import Request

__all__ = ["SignedLinks"]

log = logging.getLogger("wirehawk.web")

#: As long as the digest: a shorter key would make the signature weaker (RFC 2104, section 3).
_MIN_KEY = 32
#: Keeps these signatures apart from others the application makes with the same key.
_CONTEXT = b"wirehawk signed link 1\n"
_EXPIRES, _SIGNATURE = "link_expires", "link_signature"
#: The end of a signed target. What is before the signature is signed, including the expiry.
_SIGNED = re.compile(
    rf"(?P<signed>.*[?&]{_EXPIRES}=(?P<expires>[1-9][0-9]{{0,9}}))&{_SIGNATURE}=(?P<signature>[\w-]{{43}})", re.ASCII
)
_MAX_EXPIRES = 9_999_999_999


class SignedLinks:
    """Makes and checks links that allow ``GET`` and ``HEAD`` of one path and query until they expire.

    ``key`` is a secret of at least 32 random bytes, such as from
    ``secrets.token_bytes(32)``. Whoever has it can make links. ``clock``
    returns the seconds since the epoch.

    >>> links = SignedLinks(key)
    >>> links.sign("/files/report.pdf", 3600)
    '/files/report.pdf?link_expires=1798110000&link_signature=...'

    A route with ``signed=links`` needs such a link. A handler can also call ``links.check(request)``.
    Nothing here blocks or is awaited, and any thread may use it.
    """

    __slots__ = ("_clock", "_key")

    def __init__(self, key: bytes, *, clock: Callable[[], float] = time.time) -> None:
        if not isinstance(key, bytes):
            raise TypeError(f"key must be bytes, not {type(key).__name__}")
        if len(key) < _MIN_KEY:
            raise ValueError(f"key must have at least {_MIN_KEY} bytes, got {len(key)}")
        self._key = key
        self._clock = clock

    def sign(self, target: str, expires_in: float) -> str:
        """``target`` with an expiry, ``expires_in`` seconds from now, and a signature in its query.

        ``target`` is a path with an optional query, percent-encoded as a
        browser sends it. Anything a browser would change is a
        :class:`ValueError`: the link would not work, or with ``..`` name
        another resource. The expiry is rounded up to a full second.
        """
        _check_target(target)
        _seconds("expires_in", expires_in)
        expires = math.ceil(self._clock() + expires_in)
        if expires > _MAX_EXPIRES:
            raise ValueError(f"expires_in is too long: {expires_in!r}")
        signed = f"{target}{'&' if '?' in target else '?'}{_EXPIRES}={expires}"
        return f"{signed}&{_SIGNATURE}={self._signature(signed)}"

    def is_valid(self, request: Request) -> bool:
        """Whether ``request`` is a ``GET`` or ``HEAD`` with a link that was signed for it and has not expired."""
        target = request._channel.exchange.target
        if f"{_SIGNATURE}=" not in target:
            return False
        reason = self._refusal(request, target)
        if reason is None:
            return True
        log.debug("Refused signed link for %s %s: %s", request.method, _route_label(request), reason)
        return False

    def check(self, request: Request) -> None:
        """Raise :class:`HTTPForbidden` unless :meth:`is_valid`, and report a :class:`SecurityEvent`.

        The response doesn't tell why.
        """
        if not self.is_valid(request):
            emit(request, SecurityEventKind.SIGNED_LINK, SecurityEventOutcome.DENIED, SecurityEventReason.INVALID_LINK)
            raise HTTPForbidden()

    def _refusal(self, request: Request, target: str) -> str | None:
        if request.method not in ("GET", "HEAD"):
            return "only GET and HEAD are allowed"
        if request.is_websocket:  # a GET on HTTP/1.1, but it can send
            return "a WebSocket handshake"
        match = _SIGNED.fullmatch(target)
        if match is None:
            return "malformed"
        if not hmac.compare_digest(self._signature(match["signed"]), match["signature"]):
            return "wrong signature"
        return None if self._clock() < int(match["expires"]) else "expired"

    def _signature(self, signed: str) -> str:
        digest = hmac.digest(self._key, _CONTEXT + signed.encode(), "sha256")
        return urlsafe_b64encode(digest).rstrip(b"=").decode()


def _check_target(target: str) -> None:
    """Refuse what a client would not send exactly as it is. The errors leave out the target: it can hold secrets."""
    if not isinstance(target, str):
        raise TypeError(f"target must be a str, not {type(target).__name__}")
    try:
        sent = URL._parse(target).target if target[:1] == "/" else None  # not cached
    except (InvalidURL, UnicodeEncodeError):
        sent = None
    if sent != target:
        raise ValueError(
            "target must be a path with an optional query, percent-encoded and without dot segments or a fragment"
        )
    names = {name for name, _ in parse_qsl(target.partition("?")[2], keep_blank_values=True)}
    if not names.isdisjoint((_EXPIRES, _SIGNATURE)):
        raise ValueError(f"the query of the target must not have {_EXPIRES} or {_SIGNATURE}")
