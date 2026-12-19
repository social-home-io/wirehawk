"""HTTP errors raised from handlers; each converts to a response."""

from __future__ import annotations

from collections.abc import Iterable
from typing import TYPE_CHECKING, ClassVar, TypedDict, Unpack

from wirehawk.http import Headers, HeadersInput, reason_phrase

if TYPE_CHECKING:
    from .response import Response

__all__ = [
    "HTTPBadRequest",
    "HTTPConflict",
    "HTTPError",
    "HTTPException",
    "HTTPForbidden",
    "HTTPFound",
    "HTTPGone",
    "HTTPInternalServerError",
    "HTTPMethodNotAllowed",
    "HTTPMovedPermanently",
    "HTTPNotFound",
    "HTTPNotImplemented",
    "HTTPNotModified",
    "HTTPPermanentRedirect",
    "HTTPRedirection",
    "HTTPRequestEntityTooLarge",
    "HTTPRequestRangeNotSatisfiable",
    "HTTPSeeOther",
    "HTTPServiceUnavailable",
    "HTTPTemporaryRedirect",
    "HTTPTooManyRequests",
    "HTTPUnauthorized",
    "HTTPUnprocessableEntity",
    "HTTPUnsupportedMediaType",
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


class HTTPConflict(HTTPError):
    status = 409


class HTTPGone(HTTPError):
    status = 410


class HTTPRequestEntityTooLarge(HTTPError):
    status = 413


class HTTPUnsupportedMediaType(HTTPError):
    status = 415


class HTTPRequestRangeNotSatisfiable(HTTPError):
    status = 416


class HTTPUnprocessableEntity(HTTPError):
    status = 422


class HTTPTooManyRequests(HTTPError):
    status = 429


class HTTPInternalServerError(HTTPError):
    status = 500


class HTTPNotImplemented(HTTPError):
    status = 501


class HTTPServiceUnavailable(HTTPError):
    status = 503
