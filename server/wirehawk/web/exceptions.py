"""HTTP errors raised from handlers; each converts to a response."""

from __future__ import annotations

import math
from collections.abc import Iterable
from typing import TYPE_CHECKING, ClassVar, TypedDict, Unpack

from wirehawk.http import Headers, HeadersInput, reason_phrase

if TYPE_CHECKING:
    from .response import Response

__all__ = [
    "HTTPBadGateway",
    "HTTPBadRequest",
    "HTTPClientError",
    "HTTPConflict",
    "HTTPError",
    "HTTPException",
    "HTTPExpectationFailed",
    "HTTPFailedDependency",
    "HTTPForbidden",
    "HTTPFound",
    "HTTPGatewayTimeout",
    "HTTPGone",
    "HTTPInsufficientStorage",
    "HTTPInternalServerError",
    "HTTPLengthRequired",
    "HTTPLoopDetected",
    "HTTPMethodNotAllowed",
    "HTTPMisdirectedRequest",
    "HTTPMovedPermanently",
    "HTTPNetworkAuthenticationRequired",
    "HTTPNotAcceptable",
    "HTTPNotExtended",
    "HTTPNotFound",
    "HTTPNotImplemented",
    "HTTPNotModified",
    "HTTPPaymentRequired",
    "HTTPPermanentRedirect",
    "HTTPPreconditionFailed",
    "HTTPPreconditionRequired",
    "HTTPProxyAuthenticationRequired",
    "HTTPRedirection",
    "HTTPRequestEntityTooLarge",
    "HTTPRequestHeaderFieldsTooLarge",
    "HTTPRequestRangeNotSatisfiable",
    "HTTPRequestTimeout",
    "HTTPRequestURITooLong",
    "HTTPSeeOther",
    "HTTPServerError",
    "HTTPServiceUnavailable",
    "HTTPTemporaryRedirect",
    "HTTPTooManyRequests",
    "HTTPUnauthorized",
    "HTTPUnprocessableEntity",
    "HTTPUnsupportedMediaType",
    "HTTPUpgradeRequired",
    "HTTPVariantAlsoNegotiates",
    "HTTPVersionNotSupported",
]


class HTTPExceptionKwargs(TypedDict, total=False):
    """Keyword arguments of :class:`HTTPException` (accepted by every subclass)."""

    text: str | None
    body: bytes | None
    headers: HeadersInput
    content_type: str | None
    reason: str | None


class HTTPException(Exception):
    """Raise or return from a handler to send an HTTP error/redirect response.

    ``raise HTTPNotFound(text="no such user")``

    A plain :class:`Exception`, deliberately not a
    :class:`~wirehawk.WirehawkError`: it is control flow of the application.
    """

    status: ClassVar[int] = 500

    def __init__(
        self,
        *,
        text: str | None = None,
        body: bytes | None = None,
        headers: HeadersInput = None,
        content_type: str | None = None,
        reason: str | None = None,
    ) -> None:
        self.reason = reason or reason_phrase(self.status)
        self.headers = Headers(headers)
        if body is None and text is None and self.status >= 400:
            text = f"{self.status}: {self.reason}"
        if text is not None:
            body = text.encode()
            content_type = content_type or "text/plain; charset=utf-8"
        self.body = body or b""
        if content_type and "content-type" not in self.headers:
            self.headers["Content-Type"] = content_type
        super().__init__(f"{self.status} {self.reason}")

    def to_response(self) -> Response:
        from .response import Response  # import cycle: response.py raises HTTP exceptions

        # Only a custom phrase is kept: a hook changing the status gets the standard phrase of the new one.
        custom = self.reason if self.reason != reason_phrase(self.status) else None
        response = Response(body=self.body, status=self.status, headers=self.headers, reason=custom)
        response._from_http_exception = True
        return response


class HTTPRedirection(HTTPException):
    status = 302

    def __init__(self, location: str, **kw: Unpack[HTTPExceptionKwargs]) -> None:
        if not location or any(c in location for c in "\r\n\0"):
            raise ValueError("invalid redirect location")
        kw.setdefault("text", None)
        super().__init__(**kw)
        self.headers["Location"] = location
        self.location = location


class HTTPMovedPermanently(HTTPRedirection):
    status = 301


class HTTPFound(HTTPRedirection):
    status = 302


class HTTPSeeOther(HTTPRedirection):
    status = 303


class HTTPTemporaryRedirect(HTTPRedirection):
    status = 307


class HTTPPermanentRedirect(HTTPRedirection):
    status = 308


class HTTPNotModified(HTTPException):
    status = 304


class HTTPError(HTTPException):
    status = 500


class HTTPClientError(HTTPError):
    """Base of the 4xx errors."""

    status = 400


class HTTPServerError(HTTPError):
    """Base of the 5xx errors."""

    status = 500


class HTTPBadRequest(HTTPClientError):
    status = 400


class HTTPUnauthorized(HTTPClientError):
    status = 401


class HTTPPaymentRequired(HTTPClientError):
    status = 402


class HTTPForbidden(HTTPClientError):
    status = 403


class HTTPNotFound(HTTPClientError):
    status = 404


class HTTPMethodNotAllowed(HTTPClientError):
    status = 405

    def __init__(self, method: str, allowed: Iterable[str], **kw: Unpack[HTTPExceptionKwargs]) -> None:
        super().__init__(**kw)
        self.method = str.__str__(method)
        self.allowed = frozenset(str.__str__(item) for item in allowed)
        self.headers["Allow"] = ", ".join(sorted(self.allowed))


class HTTPNotAcceptable(HTTPClientError):
    status = 406


class HTTPProxyAuthenticationRequired(HTTPClientError):
    status = 407


class HTTPRequestTimeout(HTTPClientError):
    status = 408


class HTTPConflict(HTTPClientError):
    status = 409


class HTTPGone(HTTPClientError):
    status = 410


class HTTPLengthRequired(HTTPClientError):
    status = 411


class HTTPPreconditionFailed(HTTPClientError):
    status = 412


class HTTPRequestEntityTooLarge(HTTPClientError):
    """413. ``HTTPRequestEntityTooLarge(max_size, actual_size)`` (aiohttp's signature) sets the text
    ``"Maximum request body size {max_size} exceeded, actual body size {actual_size}"``
    unless ``text``/``body`` is given; both sizes are optional, but must be given together.
    """

    status = 413

    def __init__(
        self,
        max_size: float | None = None,
        actual_size: float | None = None,
        **kw: Unpack[HTTPExceptionKwargs],
    ) -> None:
        if (max_size is None) != (actual_size is None):
            raise TypeError("max_size and actual_size must be given together")
        if max_size is not None and actual_size is not None:
            for value in (max_size, actual_size):
                if isinstance(value, bool) or not isinstance(value, int | float):
                    raise TypeError("max_size and actual_size must be numbers")
                if not math.isfinite(value) or value < 0:
                    raise ValueError("max_size and actual_size must be finite and >= 0")
            if kw.get("text") is None and kw.get("body") is None:
                kw["text"] = f"Maximum request body size {max_size} exceeded, actual body size {actual_size}"
        super().__init__(**kw)
        self.max_size = max_size
        self.actual_size = actual_size


class HTTPRequestURITooLong(HTTPClientError):
    status = 414


class HTTPUnsupportedMediaType(HTTPClientError):
    status = 415


class HTTPRequestRangeNotSatisfiable(HTTPClientError):
    status = 416


class HTTPExpectationFailed(HTTPClientError):
    status = 417


class HTTPMisdirectedRequest(HTTPClientError):
    status = 421


class HTTPUnprocessableEntity(HTTPClientError):
    status = 422


class HTTPFailedDependency(HTTPClientError):
    status = 424


class HTTPUpgradeRequired(HTTPClientError):
    status = 426


class HTTPPreconditionRequired(HTTPClientError):
    status = 428


class HTTPTooManyRequests(HTTPClientError):
    status = 429


class HTTPRequestHeaderFieldsTooLarge(HTTPClientError):
    status = 431


class HTTPInternalServerError(HTTPServerError):
    status = 500


class HTTPNotImplemented(HTTPServerError):
    status = 501


class HTTPBadGateway(HTTPServerError):
    status = 502


class HTTPServiceUnavailable(HTTPServerError):
    status = 503


class HTTPGatewayTimeout(HTTPServerError):
    status = 504


class HTTPVersionNotSupported(HTTPServerError):
    status = 505


class HTTPVariantAlsoNegotiates(HTTPServerError):
    status = 506


class HTTPInsufficientStorage(HTTPServerError):
    status = 507


class HTTPLoopDetected(HTTPServerError):
    status = 508


class HTTPNotExtended(HTTPServerError):
    status = 510


class HTTPNetworkAuthenticationRequired(HTTPServerError):
    status = 511
