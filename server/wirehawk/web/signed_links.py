"""Links that open one resource for a limited time: :class:`SignedLinks`."""

from __future__ import annotations

import hmac
import logging
import math
import re
import time
from base64 import urlsafe_b64encode
from collections.abc import Awaitable, Callable, Coroutine
from typing import TYPE_CHECKING, Any, NoReturn, cast
from urllib.parse import parse_qsl, quote, unquote

from wirehawk.exceptions import InvalidURL
from wirehawk.http import URL

from ._dispatch import _route_label
from ._fields import is_async_callable
from .exceptions import HTTPForbidden
from .security import SecurityEventKind, SecurityEventOutcome, SecurityEventReason, emit
from .throttle import _seconds

if TYPE_CHECKING:
    from .request import AsyncRequest, Request, SyncRequest

__all__ = ["SignedLinks"]

log = logging.getLogger("wirehawk.web")

#: As long as the digest: a shorter key would make the signature weaker (RFC 2104, section 3).
_MIN_KEY = 32
#: Keeps these signatures apart from others the application makes with the same key.
_CONTEXT = b"wirehawk signed link 1\n"
#: The same for a link with a subject. A link that has the parameter by chance never passes for one.
_SUBJECT_CONTEXT = b"wirehawk signed link with subject 1\n"
_SUBJECT, _EXPIRES, _SIGNATURE = "link_subject", "link_expires", "link_signature"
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

    A link can belong to something that may end before it does, such as a
    session: sign it with a ``subject``. ``check_subject`` is called with the
    request and the subject of each such link, and says whether it is still
    valid. Without it, links with a subject are refused.

    Write it like the handlers: ``async def``, which routes with
    ``signed=links`` await, or a plain ``def``. Before an ``async def``
    handler, a plain one runs on the event loop and must not wait. The
    threaded execution mode needs a plain one, and so do :meth:`check` and
    :meth:`is_valid`.

    >>> links = SignedLinks(key)
    >>> links.sign("/files/report.pdf", 3600)
    '/files/report.pdf?link_expires=1798110000&link_signature=...'

    A route with ``signed=links`` needs such a link. A handler can also call ``links.check(request)``.
    Its methods are not awaited, and any thread may use them.
    """

    __slots__ = ("_check_async", "_check_subject", "_clock", "_key")

    def __init__(
        self,
        key: bytes,
        *,
        clock: Callable[[], float] = time.time,
        check_subject: (
            Callable[[AsyncRequest, str], Awaitable[bool]]
            | Callable[[Request, str], bool]
            | Callable[[SyncRequest, str], bool]
            | None
        ) = None,
    ) -> None:
        if not isinstance(key, bytes):
            raise TypeError(f"key must be bytes, not {type(key).__name__}")
        if len(key) < _MIN_KEY:
            raise ValueError(f"key must have at least {_MIN_KEY} bytes, got {len(key)}")
        if check_subject is not None and not callable(check_subject):
            raise TypeError(f"check_subject must be callable, not {type(check_subject).__name__}")
        self._check_async = check_subject is not None and is_async_callable(check_subject)
        cls = type(self)
        if self._check_async and (cls.check is not SignedLinks.check or cls.is_valid is not SignedLinks.is_valid):
            # Routes can't await these methods, so they would leave out what the subclass adds.
            raise TypeError(f"{cls.__name__} overrides check() or is_valid(): check_subject must be a plain def then")
        self._check_subject = cast("Callable[[Request, str], Any] | None", check_subject)
        self._key = key
        self._clock = clock

    def sign(self, target: str, expires_in: float, *, subject: str | None = None) -> str:
        """``target`` with an expiry, ``expires_in`` seconds from now, and a signature in its query.

        ``target`` is a path with an optional query, percent-encoded as a
        browser sends it. Anything a browser would change is a
        :class:`ValueError`: the link would not work, or with ``..`` name
        another resource. The expiry is rounded up to a full second.

        ``subject`` is what the link belongs to, for ``check_subject``.
        Whoever has the link can read it, so it must not be a secret, such as
        the value of a session cookie.
        """
        _check_target(target)
        _seconds("expires_in", expires_in)
        expires = math.ceil(self._clock() + expires_in)
        if expires > _MAX_EXPIRES:
            raise ValueError(f"expires_in is too long: {expires_in!r}")
        context = _CONTEXT
        if subject is not None:
            context = _SUBJECT_CONTEXT
            target += f"{'&' if '?' in target else '?'}{_SUBJECT}={_quoted(subject)}"
        signed = f"{target}{'&' if '?' in target else '?'}{_EXPIRES}={expires}"
        return f"{signed}&{_SIGNATURE}={self._signature(context, signed)}"

    def is_valid(self, request: Request) -> bool:
        """Whether ``request`` is a ``GET`` or ``HEAD`` with a link that was signed for it and has not expired.

        If the link has a subject, ``check_subject`` has to accept it, too. An ``async def`` one is a
        :class:`TypeError`: nothing is awaited here.
        """
        if self._check_async:
            raise TypeError(
                "check_subject is an async def, which check() and is_valid() cannot await: use signed= on the route, "
                "or ask subject() and await your own check"
            )
        valid, subject = self._read(request)
        if subject is None:
            return valid
        if self._check_subject is None:
            return _refused(request, "it has a subject, and there is no check_subject")
        return _answer(request, self._check_subject(request, subject))

    def subject(self, request: Request) -> str | None:
        """The subject of a valid link, without calling ``check_subject``; ``None``: no valid link, or no subject.

        For a check of your own.
        """
        return self._read(request)[1]

    def check(self, request: Request) -> None:
        """Raise :class:`HTTPForbidden` unless :meth:`is_valid`, and report a :class:`SecurityEvent`.

        The response doesn't tell why.
        """
        if not self.is_valid(request):
            _deny(request)

    async def _check_with_await(self, request: AsyncRequest) -> None:
        """:meth:`check` with an ``async def`` ``check_subject``, for the dispatcher."""
        valid, subject = self._read(request)
        if subject is not None:
            valid = _answer(request, await cast("Callable[[Request, str], Any]", self._check_subject)(request, subject))
        if not valid:
            _deny(request)

    def _read(self, request: Request) -> tuple[bool, str | None]:
        """Whether the link is valid apart from its subject, and then that subject."""
        target = request._channel.exchange.target
        if f"{_SIGNATURE}=" not in target:
            return False, None
        subject = None
        if f"{_SUBJECT}=" in target:
            # The parameter before the expiry. A value or the path may contain the name, too:
            # "/a?next=/b?link_subject=x".
            name, _, value = target.partition("?")[2].split("&")[-3:][0].partition("=")
            if name == _SUBJECT:
                subject = unquote(value)
        reason = self._refusal(request, target, _CONTEXT if subject is None else _SUBJECT_CONTEXT)
        if reason is not None:
            return _refused(request, reason), None
        return True, subject

    def _refusal(self, request: Request, target: str, context: bytes) -> str | None:
        if request.method not in ("GET", "HEAD"):
            return "only GET and HEAD are allowed"
        if request.is_websocket:  # a GET on HTTP/1.1, but it can send
            return "a WebSocket handshake"
        match = _SIGNED.fullmatch(target)
        if match is None:
            return "malformed"
        if not hmac.compare_digest(self._signature(context, match["signed"]), match["signature"]):
            return "wrong signature"
        return None if self._clock() < int(match["expires"]) else "expired"

    def _signature(self, context: bytes, signed: str) -> str:
        digest = hmac.digest(self._key, context + signed.encode(), "sha256")
        return urlsafe_b64encode(digest).rstrip(b"=").decode()


def _answer(request: Request, accepted: object) -> bool:
    """What ``check_subject`` returned."""
    if not isinstance(accepted, bool):  # a coroutine is true
        if isinstance(accepted, Coroutine):
            accepted.close()  # the error says enough, without a warning that it was never awaited
        raise TypeError(f"check_subject must return a bool, not {type(accepted).__name__}")
    return accepted or _refused(request, "check_subject refused its subject")


def _deny(request: Request) -> NoReturn:
    emit(request, SecurityEventKind.SIGNED_LINK, SecurityEventOutcome.DENIED, SecurityEventReason.INVALID_LINK)
    raise HTTPForbidden()


def _refused(request: Request, reason: str) -> bool:
    log.debug("Refused signed link for %s %s: %s", request.method, _route_label(request), reason)
    return False


def _quoted(subject: str) -> str:
    if not isinstance(subject, str):
        raise TypeError(f"subject must be a str or None, not {type(subject).__name__}")
    if not subject:  # an id that is missing must not make a link that belongs to nobody
        raise ValueError("subject must not be empty")
    try:
        return quote(subject, safe="")
    except UnicodeEncodeError:
        raise ValueError("subject must be valid Unicode text") from None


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
    if not names.isdisjoint((_SUBJECT, _EXPIRES, _SIGNATURE)):
        raise ValueError(f"the query of the target must not have {_SUBJECT}, {_EXPIRES} or {_SIGNATURE}")
