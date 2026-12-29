"""Devices that logged in before have login attempts of their own: :class:`KnownDevices`."""

from __future__ import annotations

import hmac
import math
import re
import secrets
import time
from base64 import urlsafe_b64encode
from collections.abc import Callable, Hashable
from typing import TYPE_CHECKING

from .throttle import _seconds

if TYPE_CHECKING:
    from .request import Request
    from .response import StreamResponse

__all__ = ["KnownDevices"]

#: As long as the digest: a shorter key would make the signature weaker (RFC 2104, section 3).
_MIN_KEY = 32
#: Browsers keep no cookie for longer (RFC 6265bis, section 5.5).
_MAX_AGE = 400 * 86400
#: Keep these signatures apart from others the application makes with the same key, and from each other.
_NAME_CONTEXT, _VALUE_CONTEXT = b"wirehawk known device name 1\n", b"wirehawk known device 1\n"
_COOKIE = re.compile(r"[A-Za-z0-9_-]{1,64}")
#: When it expires, a random part, and the signature of both and the account.
_VALUE = re.compile(r"(?P<signed>(?P<expires>[1-9][0-9]{0,9})\.(?P<device>[A-Za-z0-9_-]{22}))\.(?P<signature>.{43})")


class KnownDevices:
    """Lets a device that logged in to an account before keep login attempts of its own.

    A limit per account also lets strangers use up the attempts of somebody
    else. With this, a login handler marks the browser after a success, and
    from then on the attempts it makes for that account count separately:

    >>> protection = LoginProtection(networks=..., accounts=..., known_devices=KnownDevices(key))
    >>> with request.login_attempt(user) as attempt:
    ...     ...
    ...     attempt.succeeded()
    >>> response = Response(text="welcome")
    >>> attempt.remember(response)

    ``key`` is a secret of at least 32 random bytes, such as from
    ``secrets.token_bytes(32)``. ``max_age`` is how many seconds a device
    stays known after a login, at most 400 days. ``cookie`` is what the names of
    the cookies begin with. ``secure=False`` is for a server without TLS:
    browsers take the cookies over HTTPS only otherwise. ``clock`` returns the
    seconds since the epoch.

    The cookie is no login: it only gives attempts, as many as
    ``LoginProtection.accounts`` allows, and all known devices of an account
    together have five times as many. It is signed for one account, which it
    doesn't name, and a device has one for each. Nothing is stored for it here.
    """

    __slots__ = ("_clock", "_key", "_prefix", "_secure", "max_age")

    def __init__(
        self,
        key: bytes,
        *,
        max_age: float = 90 * 86400,
        cookie: str = "known_device",
        secure: bool = True,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if not isinstance(key, bytes):
            raise TypeError(f"key must be bytes, not {type(key).__name__}")
        if len(key) < _MIN_KEY:
            raise ValueError(f"key must have at least {_MIN_KEY} bytes, got {len(key)}")
        _seconds("max_age", max_age)
        if max_age > _MAX_AGE:
            raise ValueError(f"max_age must be at most 400 days, as long as browsers keep a cookie, got {max_age!r}")
        if not isinstance(cookie, str) or _COOKIE.fullmatch(cookie) is None or cookie.startswith("__"):
            raise ValueError(f"cookie must be up to 64 letters, digits, '_' and '-' without '__' first, got {cookie!r}")
        if not isinstance(secure, bool):
            raise TypeError(f"secure must be a bool, not {type(secure).__name__}")
        self.max_age = max_age
        self._key = key
        # Nobody but this host can set a __Host- cookie, also no other subdomain.
        self._prefix = f"__Host-{cookie}_" if secure else f"{cookie}_"
        self._secure = secure
        self._clock = clock

    def _find(self, request: Request, account: Hashable) -> str | None:
        """The random part of the request's valid cookie for ``account``; ``None``: not a known device."""
        encoded = _encoded(account)
        value = request.cookies.get(self._name(encoded))
        if value is None or (m := _VALUE.fullmatch(value)) is None or int(m["expires"]) <= self._clock():
            return None
        expected = self._digest(_VALUE_CONTEXT, m["signed"], encoded)
        if not hmac.compare_digest(m["signature"].encode("utf-8", "surrogatepass"), expected.encode()):
            return None
        return m["device"]

    def _remember(self, response: StreamResponse, account: Hashable) -> None:
        """A new cookie after each login: a copy of an old one shares no attempts with it."""
        encoded = _encoded(account)
        signed = f"{math.ceil(self._clock() + self.max_age)}.{secrets.token_urlsafe(16)}"
        response.set_cookie(
            self._name(encoded),
            f"{signed}.{self._digest(_VALUE_CONTEXT, signed, encoded)}",
            max_age=math.ceil(self.max_age),
            secure=self._secure,
            httponly=True,
        )

    def _name(self, encoded: bytes) -> str:
        """One per account, for a device that several people use. It doesn't tell which account."""
        return self._prefix + self._digest(_NAME_CONTEXT, "", encoded)[:12]

    def _digest(self, context: bytes, signed: str, encoded: bytes) -> str:
        message = b"%s%s\n%s\n%s" % (context, self._prefix.encode(), signed.encode(), encoded)
        return urlsafe_b64encode(hmac.digest(self._key, message, "sha256")).rstrip(b"=").decode()


def _encoded(account: Hashable) -> bytes:
    """``account`` as bytes that no other account has."""
    if isinstance(account, str):
        kind, data = b"s", account.encode("utf-8", "surrogatepass")
    elif isinstance(account, bytes):
        kind, data = b"b", account
    elif isinstance(account, int) and not isinstance(account, bool):
        kind, data = b"i", b"%d" % account
    elif isinstance(account, tuple):
        kind, data = b"t", b"".join(map(_encoded, account))
    else:
        raise TypeError(
            f"known_devices needs accounts that are str, bytes, int or a tuple of these, not {type(account).__name__}"
        )
    return b"%s%d:%s" % (kind, len(data), data)
