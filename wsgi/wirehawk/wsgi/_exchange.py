"""One HTTP request of a WSGI application."""

from __future__ import annotations

import logging
from collections.abc import Iterable, Iterator
from typing import TYPE_CHECKING, Any, Final, cast

from wirehawk.web import StreamResponse, SyncStreamResponse
from wirehawk.web._gateway import ResponseHead, StartResponse

from ._files import InputStream

if TYPE_CHECKING:
    from wsgiref.types import WSGIApplication

    from wirehawk.web._gateway import GatewayCall

__all__ = ["Exchange"]

log = logging.getLogger("wirehawk.wsgi")

_END: Final = object()


def _bytes(chunk: object) -> bytes:
    if not isinstance(chunk, bytes):
        raise TypeError(f"a WSGI application's response consists of bytes, not {type(chunk).__name__}")
    return chunk


class Exchange:
    """The way of a response to the client, if it isn't the usual one.

    The core has done that (``serve_wsgi``): a body that was there, and a response in one piece. This has
    everything else, from the start with :meth:`run`, or from where the core came to with :meth:`finish`.
    """

    __slots__ = ("_bodyless", "_call", "_input", "_left", "_start", "_stream")

    def __init__(self, call: GatewayCall, start: StartResponse | None = None, body: InputStream | None = None) -> None:
        self._call = call
        self._input = body
        #: The application's ``start_response``.
        self._start = StartResponse(call, self) if start is None else start
        self._stream: SyncStreamResponse | None = None  # the response if it is sent in pieces
        self._left: int | None = None  # of the declared length then
        self._bodyless = False  # and then: the client gets no body

    def run(self, app: WSGIApplication, environ: dict[str, Any]) -> StreamResponse | None:
        """Call ``app`` and send its response."""
        try:
            result = app(environ, cast("Any", self._start))
            return self.finish(result, b"", None)
        except Exception as exc:
            failure = None if self._input is None else self._input.failure
            if failure is None or self._start.sent or exc is failure:
                raise
            # Frameworks raise errors of their own when they can't read the body.
            log.debug("The WSGI application raised after its request had failed", exc_info=exc)
            raise failure from None
        finally:
            self._start.end()

    def finish(self, result: Iterable[bytes], chunk: bytes, chunks: Iterator[object] | None) -> StreamResponse | None:
        """Send what the application returned. ``chunk`` and ``chunks``: what was taken of it, and what is left."""
        try:
            return self._send(chunk, iter(result) if chunks is None else chunks, whole=type(result) in (list, tuple))
        finally:
            # After the response: whatever it does, such as work that the application put off, the client
            # doesn't wait for it.
            if (close := getattr(result, "close", None)) is not None:
                try:
                    close()
                except Exception as exc:
                    self.close_failed(exc)

    @staticmethod
    def close_failed(exc: Exception) -> None:
        log.error("close() of a WSGI application's response failed", exc_info=exc)

    @staticmethod
    def warn_of_excess(length: int | None) -> None:
        log.error("A WSGI application sent more than its Content-Length of %s: the rest is dropped", length)

    def write(self, data: bytes) -> None:
        """What ``start_response`` returns: sends at once, and waits for a slow client."""
        self._put(_bytes(data))

    # ------------------------------------------------------------ the response
    def _head(self) -> ResponseHead:
        if self._input is not None and self._input.failure is not None:  # the server has its own answer, such as 413
            raise self._input.failure
        if (head := self._start.head) is None:
            raise RuntimeError("the WSGI application returned without calling start_response()")
        return head

    def _without_body(self, head: ResponseHead) -> bool:
        """The client gets no body, and the declared length is that of one it would have got."""
        return self._call.method == "HEAD" or head.status in (204, 304)

    def _respond(self, head: ResponseHead, body: bytes) -> StreamResponse | None:
        """Send the complete response."""
        length = head.length
        if length is None or length == len(body):
            pass
        elif self._without_body(head):
            body = b""  # the declared length stays
        else:
            if length > len(body):
                raise RuntimeError(f"the WSGI application sent {len(body)} bytes with a Content-Length of {length}")
            self.warn_of_excess(length)
            body = body[:length]
        response = self._call.respond(head, body)
        self._start.sent = True
        return response

    def _open(self) -> SyncStreamResponse:
        """Send the head of a response that comes in pieces."""
        head = self._head()
        if self._start.sent:
            raise RuntimeError("the WSGI application called write() after its response")
        stream = SyncStreamResponse(status=head.status, reason=head.reason, headers=head.headers)
        stream.prepare(self._call.request)
        self._stream = stream
        self._bodyless = self._without_body(head)
        self._left = None if self._bodyless else head.length
        self._start.sent = True
        return stream

    def _put(self, chunk: bytes) -> None:
        """Send a piece, up to the declared length."""
        stream = self._stream or self._open()
        if (left := self._left) is not None:
            if len(chunk) > left:
                self.warn_of_excess(self._head().length)
                chunk = chunk[:left]
            self._left = left - len(chunk)
        if chunk and not self._bodyless:
            stream.write(chunk)

    def _send(self, chunk: bytes, chunks: Iterator[object], *, whole: bool) -> StreamResponse | None:
        """``whole``: the application has all of its chunks ready, so there is nothing to wait for."""
        if whole and self._stream is None:
            chunk = b"".join(map(_bytes, (chunk, *chunks)))
            chunks = iter(())
        chunk = _bytes(chunk)
        while not chunk and self._stream is None:  # it may call start_response() as late as for its first bytes
            if (more := next(chunks, _END)) is _END:
                break
            chunk = _bytes(more)
        if self._stream is None:
            head = self._head()
            head_only = self._call.method == "HEAD"
            if head.length is None:
                complete = whole if chunk else not head_only  # HEAD: the length that there would be isn't known
            else:
                complete = whole or not chunk or len(chunk) >= head.length or self._without_body(head)
            if complete:
                return self._respond(head, chunk)
        self._put(chunk)
        stream = self._stream or self._open()
        # Not further than its Content-Length, as PEP 3333 says: what comes then may take its time.
        while self._left != 0 and not self._bodyless:
            if (more := next(chunks, _END)) is _END:
                break
            self._put(_bytes(more))
        stream.write_eof()
        return stream
