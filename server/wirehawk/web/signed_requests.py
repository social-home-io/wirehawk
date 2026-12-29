"""Requests that the sender signed, such as those of webhooks: :class:`SignedRequests`."""

from __future__ import annotations

import binascii
import hashlib
import hmac
import inspect
import logging
import re
import time
from collections.abc import Awaitable, Callable, Collection
from enum import StrEnum
from typing import TYPE_CHECKING, Any, NoReturn, cast

from ._dispatch import _route_label
from ._fields import is_async_callable, is_token
from .auth import _emit_refusal
from .exceptions import HTTPConflict, HTTPForbidden
from .security import SecurityEventKind, SecurityEventOutcome, SecurityEventReason, emit
from .throttle import _seconds

if TYPE_CHECKING:
    from .request import Request

__all__ = ["SignatureEncoding", "SignedRequests"]

log = logging.getLogger("wirehawk.web")

#: Services choose the key, and not all take 32 bytes. Below this one can be guessed.
_MIN_KEY = 16
_HEX = re.compile(r"[0-9A-Fa-f]{64}")
_BASE64 = re.compile(r"[0-9A-Za-z+/]{43}=")
_TIMESTAMP = re.compile(r"[0-9]{1,12}")


class SignatureEncoding(StrEnum):
    """How a sender writes the 32 bytes of a signature."""

    HEX = "hex"
    BASE64 = "base64"


class SignedRequests:
    """Accepts only requests whose body the sender signed with HMAC-SHA256, for ``signed=`` of a route.

    >>> webhook = SignedRequests(key, signature_header="X-Signature", timestamp_header="X-Timestamp")
    >>> @app.post("/hook", signed=webhook)
    ... async def hook(request: AsyncRequest) -> Response: ...

    * ``keys``: the secret shared with the sender, at least 16 bytes. Several while one replaces another.
    * ``signature_header``: the header with the signature.
    * ``timestamp_header``: the header that says when the request was signed, in seconds since the
      epoch. ``None``: the sender doesn't say, so a recorded request stays valid.
    * ``tolerance``: how many seconds the timestamp may differ from the clock.
    * ``prefix``: what the header has before the signature, such as ``"sha256="``.
    * ``encoding``: of the signature.
    * ``message``: a plain function that returns the signed bytes from the request, the timestamp ("" without
      a ``timestamp_header``) and the body. By default these are the timestamp, a dot and the body, or only the body.
      A ``LookupError`` or ``ValueError`` in it refuses the request.
    * ``claim``: a function, ``async def`` or ``def``, that gets an ID of what was signed, once the
      signature is found valid. It stores it and returns ``True``, or ``False`` if it was there already:
      then the answer is 409.
    * ``clock`` returns the seconds since the epoch.

    The handler starts once the whole body is there and its signature is valid. Any thread may use an instance.
    """

    __slots__ = (
        "_claim",
        "_claim_async",
        "_clock",
        "_encoding",
        "_keys",
        "_message",
        "_prefix",
        "_signature_header",
        "_timestamp_header",
        "_tolerance",
    )

    def __init__(
        self,
        keys: bytes | Collection[bytes],
        *,
        signature_header: str,
        timestamp_header: str | None,
        tolerance: float = 300,
        prefix: str = "",
        encoding: SignatureEncoding = SignatureEncoding.HEX,
        message: Callable[[Request, str, bytes], bytes] | None = None,
        claim: Callable[[str], Awaitable[bool] | bool] | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._keys = _check_keys(keys)
        for name, header in (("signature_header", signature_header), ("timestamp_header", timestamp_header)):
            if not is_token(header) and (header is not None or name == "signature_header"):
                raise ValueError(f"{name} is not a header name: {header!r}")
        if timestamp_header is not None and timestamp_header.lower() == signature_header.lower():
            raise ValueError("signature_header and timestamp_header must be different headers")
        _seconds("tolerance", tolerance)
        if not isinstance(prefix, str):
            raise TypeError(f"prefix must be a str, not {type(prefix).__name__}")
        if not isinstance(encoding, SignatureEncoding):
            raise TypeError(f"encoding must be a SignatureEncoding, not {type(encoding).__name__}")
        for name, function in (("message", message), ("claim", claim)):
            if function is not None and not callable(function):
                raise TypeError(f"{name} must be callable, not {type(function).__name__}")
        if message is not None and is_async_callable(message):
            raise TypeError("message must be a plain def: it only puts together what was signed")
        self._signature_header = signature_header
        self._timestamp_header = timestamp_header
        self._tolerance = tolerance
        self._prefix = prefix
        self._encoding = encoding
        self._message = message
        self._claim = claim
        self._claim_async = claim is not None and is_async_callable(claim)
        self._clock = clock

    def is_valid(self, request: Request, body: bytes) -> bool:
        """Whether ``request`` has a valid signature for ``body`` and is not too old.

        For handlers that decide themselves. It doesn't call ``claim``.
        """
        reason, _ = self._verify(request, body)
        if reason is not None:
            _log_refusal(request, reason)
        return reason is None

    # ------------------------------------------------------------ for the dispatchers
    def _check_head(self, request: Request) -> None:
        """Refuse what the body can't make valid, before it is received."""
        if request.is_websocket or request.method == "CONNECT":  # what it sends later is not signed
            _refuse(request, "not a request with a complete body")
        head = self._read_head(request)
        if isinstance(head, str):
            _refuse(request, head)

    def _check_body(self, request: Request, body: bytes) -> str | None:
        """Raise unless the signature is valid; returns the ID to claim (``None``: nobody wants to know)."""
        if request._reader()._at.taken != len(body):  # nobody can sign the rest of a body
            raise RuntimeError(
                "the signature cannot be checked: something before it, such as a middleware, read the body in "
                "another way than with request.read()"
            )
        try:
            reason, message = self._verify(request, body)
        except Exception as exc:
            _emit_refusal(request, SecurityEventKind.SIGNED_REQUEST, exc)
            raise
        if reason is not None:
            _refuse(request, reason)
        return None if self._claim is None else hashlib.sha256(message).hexdigest()

    async def _claim_with_await(self, request: Request, delivery: str) -> None:
        claim = cast("Callable[[str], Awaitable[bool]]", self._claim)
        try:
            new = _check_claim(await claim(delivery))
        except Exception as exc:
            _emit_refusal(request, SecurityEventKind.SIGNED_REQUEST, exc)
            raise
        if not new:
            _refuse_repeat(request)

    def _claim_blocking(self, request: Request, delivery: str) -> None:
        claim = cast("Callable[[str], bool]", self._claim)
        try:
            new = _check_claim(claim(delivery))
        except Exception as exc:
            _emit_refusal(request, SecurityEventKind.SIGNED_REQUEST, exc)
            raise
        if not new:
            _refuse_repeat(request)

    # ------------------------------------------------------------ the signature
    def _read_head(self, request: Request) -> tuple[bytes, str] | str:
        """The signature and the timestamp, or why the request is refused."""
        values = request.headers.get_all(self._signature_header)
        if len(values) != 1:  # another server could read another one
            return "no signature or more than one"
        signature = _decode(values[0], self._prefix, self._encoding)
        if signature is None:
            return "malformed signature"
        if self._timestamp_header is None:
            return signature, ""
        times = request.headers.get_all(self._timestamp_header)
        if len(times) != 1 or _TIMESTAMP.fullmatch(times[0]) is None:
            return "malformed timestamp"
        if abs(self._clock() - int(times[0])) > self._tolerance:
            return "too old or from the future"
        return signature, times[0]

    def _verify(self, request: Request, body: bytes) -> tuple[str | None, bytes]:
        """Why the request is refused (``None``: it is valid), and what was signed."""
        # The age once more: a client can take its time to send the body.
        head = self._read_head(request)
        if isinstance(head, str):
            return head, b""
        signature, timestamp = head
        if self._message is not None:
            try:
                message = self._message(request, timestamp, body)
            except (LookupError, ValueError) as exc:  # a header that anybody can leave out or fill with anything
                return f"message raised {type(exc).__name__}", b""
            if not isinstance(message, bytes):
                raise TypeError(f"SignedRequests: message returned {type(message).__name__}, expected bytes")
        else:
            message = body if self._timestamp_header is None else b"%b.%b" % (timestamp.encode(), body)
        for key in self._keys:
            if hmac.compare_digest(hmac.digest(key, message, "sha256"), signature):
                return None, message
        return "wrong signature", message


def _check_keys(keys: object) -> tuple[bytes, ...]:
    """The errors leave out the keys."""
    found = (keys,) if isinstance(keys, bytes) else keys
    if isinstance(found, str) or not isinstance(found, Collection):
        raise TypeError(f"keys must be bytes or a collection of bytes, not {type(keys).__name__}")
    if not found:
        raise ValueError("keys must have at least one key")
    for key in found:
        if not isinstance(key, bytes):
            raise TypeError(f"keys: expected bytes, got {type(key).__name__}")
        if len(key) < _MIN_KEY:
            raise ValueError(f"a key must have at least {_MIN_KEY} bytes, got {len(key)}")
    return tuple(found)


def _decode(value: str, prefix: str, encoding: SignatureEncoding) -> bytes | None:
    if not value.startswith(prefix):
        return None
    value = value[len(prefix) :]
    if encoding is SignatureEncoding.HEX:
        return bytes.fromhex(value) if _HEX.fullmatch(value) else None
    return binascii.a2b_base64(value) if _BASE64.fullmatch(value) else None


def _check_claim(result: Any) -> bool:
    if not isinstance(result, bool):  # a coroutine or a count would let repeats pass
        if inspect.iscoroutine(result):
            result.close()
        raise TypeError(f"SignedRequests: claim returned {type(result).__name__}, expected a bool")
    return result


def _log_refusal(request: Request, reason: str) -> None:
    log.debug("Refused signed request for %s %s: %s", request.method, _route_label(request), reason)


def _refuse(request: Request, reason: str) -> NoReturn:
    """The response doesn't tell why."""
    _log_refusal(request, reason)
    emit(
        request,
        SecurityEventKind.SIGNED_REQUEST,
        SecurityEventOutcome.DENIED,
        SecurityEventReason.INVALID_SIGNATURE,
    )
    raise HTTPForbidden()


def _refuse_repeat(request: Request) -> NoReturn:
    _log_refusal(request, "claimed before")
    emit(request, SecurityEventKind.SIGNED_REQUEST, SecurityEventOutcome.DENIED, SecurityEventReason.REPEATED)
    raise HTTPConflict()
