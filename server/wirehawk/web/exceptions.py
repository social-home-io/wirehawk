"""HTTP errors raised from handlers; each converts to a response."""

from __future__ import annotations

from collections.abc import Iterable
from typing import TYPE_CHECKING, ClassVar, TypedDict, Unpack

from wirehawk.http import Headers, HeadersInput, reason_phrase

if TYPE_CHECKING:
    from .response import Response

__all__ = [
    "HTTPBadGateway",
    "HTTPBadRequest",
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
    """Raise from a handler to send an HTTP error/redirect response.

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

        return Response(body=self.body, status=self.status, headers=self.headers, reason=self.reason)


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


class HTTPBadRequest(HTTPError):
    status = 400


class HTTPUnauthorized(HTTPError):
    status = 401


class HTTPPaymentRequired(HTTPError):
    status = 402


class HTTPForbidden(HTTPError):
    status = 403


class HTTPNotFound(HTTPError):
    status = 404


class HTTPMethodNotAllowed(HTTPError):
    status = 405

    def __init__(self, method: str, allowed: Iterable[str], **kw: Unpack[HTTPExceptionKwargs]) -> None:
        super().__init__(**kw)
        self.method = method
        self.allowed = frozenset(allowed)
        self.headers["Allow"] = ", ".join(sorted(self.allowed))


class HTTPNotAcceptable(HTTPError):
    status = 406


class HTTPProxyAuthenticationRequired(HTTPError):
    status = 407


class HTTPRequestTimeout(HTTPError):
    status = 408


class HTTPConflict(HTTPError):
    status = 409


class HTTPGone(HTTPError):
    status = 410


class HTTPLengthRequired(HTTPError):
    status = 411


class HTTPPreconditionFailed(HTTPError):
    status = 412


class HTTPRequestEntityTooLarge(HTTPError):
    """413. ``HTTPRequestEntityTooLarge(max_size, actual_size)`` (aiohttp's signature) sets the text
    ``"Maximum request body size {max_size} exceeded, actual body size {actual_size}"``
    unless ``text``/``body`` is given; both sizes are optional, but must be given together.
    """

    status = 413

    def __init__(
        self, max_size: int | None = None, actual_size: int | None = None, **kw: Unpack[HTTPExceptionKwargs]
    ) -> None:
        if (max_size is None) != (actual_size is None):
            raise TypeError("max_size and actual_size must be given together")
        if max_size is not None and actual_size is not None:
            for value in (max_size, actual_size):
                if isinstance(value, bool) or not isinstance(value, int):
                    raise TypeError("max_size and actual_size must be int")
                if value < 0:
                    raise ValueError("max_size and actual_size must be >= 0")
            if kw.get("text") is None and kw.get("body") is None:
                kw["text"] = f"Maximum request body size {max_size} exceeded, actual body size {actual_size}"
        super().__init__(**kw)
        self.max_size = max_size
        self.actual_size = actual_size


class HTTPRequestURITooLong(HTTPError):
    status = 414


class HTTPUnsupportedMediaType(HTTPError):
    status = 415


class HTTPRequestRangeNotSatisfiable(HTTPError):
    status = 416


class HTTPExpectationFailed(HTTPError):
    status = 417


class HTTPMisdirectedRequest(HTTPError):
    status = 421


class HTTPUnprocessableEntity(HTTPError):
    status = 422


class HTTPFailedDependency(HTTPError):
    status = 424


class HTTPUpgradeRequired(HTTPError):
    status = 426


class HTTPPreconditionRequired(HTTPError):
    status = 428


class HTTPTooManyRequests(HTTPError):
    status = 429


class HTTPRequestHeaderFieldsTooLarge(HTTPError):
    status = 431


class HTTPInternalServerError(HTTPError):
    status = 500


class HTTPNotImplemented(HTTPError):
    status = 501


class HTTPBadGateway(HTTPError):
    status = 502


class HTTPServiceUnavailable(HTTPError):
    status = 503


class HTTPGatewayTimeout(HTTPError):
    status = 504


class HTTPVersionNotSupported(HTTPError):
    status = 505


class HTTPVariantAlsoNegotiates(HTTPError):
    status = 506


class HTTPInsufficientStorage(HTTPError):
    status = 507


class HTTPLoopDetected(HTTPError):
    status = 508


class HTTPNotExtended(HTTPError):
    status = 510


class HTTPNetworkAuthenticationRequired(HTTPError):
    status = 511
