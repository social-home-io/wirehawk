"""One HTTP request of an ASGI application."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Iterable
from typing import Any

from wirehawk.exceptions import ConnectionClosedError, ReadTimeout
from wirehawk.web import AsyncRequest, AsyncStreamResponse, HTTPException, Response, StreamResponse

from ._types import ASGIApp, Message, Scope

__all__ = ["HTTPExchange", "response_headers"]

log = logging.getLogger("wirehawk.asgi")


def response_headers(raw: Iterable[Iterable[bytes]]) -> list[tuple[str, str]]:
    """The headers of an ASGI message."""
    headers = [(bytes(name).decode("latin-1"), bytes(value).decode("latin-1")) for name, value in raw]
    for name, _ in headers:
        if name.startswith(":"):  # not a header: HTTP/2 has its own, and the server uses them internally
            raise ValueError(f"invalid header name {name!r}")
    return headers


def _length(headers: list[tuple[str, str]]) -> int | None:
    """The body's length by ``Content-Length``; ``None`` if there is none, or none to rely on."""
    values = [value for name, value in headers if name.lower() == "content-length"]
    return int(values[0]) if len(values) == 1 and values[0].isdecimal() else None


class HTTPExchange:
    """The ``receive`` and ``send`` of one request, and what became of it.

    An application is told ``http.disconnect`` whenever nobody waits for its
    response any more: the client left, the response is complete, or the
    request's body was too large or too slow. Then the server has an answer of
    its own (413, 408), and the application's is dropped.
    """

    __slots__ = ("_body_read", "_ended", "_failure", "_gone", "_head", "_request", "_response", "_sent", "_stream")

    def __init__(self, request: AsyncRequest) -> None:
        self._request = request
        self._body_read = False
        #: ``http.response.start``, held until the first part of the body shows whether it is the only one.
        self._head: tuple[int, list[tuple[str, str]]] | None = None
        self._stream: AsyncStreamResponse | None = None  # the response while it is sent in pieces
        #: A response that was sent whole with its first part, while the application still has to end it.
        self._sent: Response | None = None
        self._response: StreamResponse | None = None  # the complete response
        #: What ``receive`` waits for once the response was sent and not ended.
        self._ended: asyncio.Future[None] | None = None
        #: What ended the request in place of the application: the server answers it, or knows it.
        self._failure: Exception | None = None
        self._gone = False  # the client left before the response was complete

    async def run(self, app: ASGIApp, scope: Scope) -> StreamResponse:
        """Call ``app``; returns the response, which was sent already."""
        try:
            await app(scope, self.receive, self.send)
        except Exception as exc:
            if self._failure is None or self._response is not None:
                raise
            # It was told that the request is over, and many frameworks raise an error of their own then.
            log.debug("The ASGI application raised after the request had failed", exc_info=exc)
            raise self._failure from None
        return self.result()

    @property
    def ended(self) -> bool:
        """The response is complete, or nobody waits for it any more."""
        return self._response is not None or self._failure is not None

    def result(self) -> StreamResponse:
        """The response that was sent, once the application returned."""
        if self._response is not None:
            return self._response
        if self._failure is not None:
            raise self._failure
        if self._gone:
            self._request.abort()
            return Response()  # discarded
        what = "completing" if self._stream or self._head or self._sent else "starting"
        raise RuntimeError(f"the ASGI application returned without {what} its response")

    async def receive(self) -> Message:
        if not self._body_read:
            content = self._request.content
            try:
                chunk = b"" if content.at_eof() else await content.readany()
            except (ConnectionClosedError, ReadTimeout, HTTPException) as exc:
                self._body_read = True
                if self._response is None:
                    self._failure = exc
                return {"type": "http.disconnect"}
            self._body_read = content.at_eof()
            return {"type": "http.request", "body": chunk, "more_body": not self._body_read}
        if self._response is None and self._failure is None:
            if self._sent is None and await self._request.wait_disconnected():
                self._gone = True
            elif self._response is None and self._failure is None:
                # The client has everything. The application is not done yet, and some end their work when told.
                if self._ended is None:
                    self._ended = asyncio.get_running_loop().create_future()
                await asyncio.shield(self._ended)
        return {"type": "http.disconnect"}

    async def send(self, message: Message) -> None:
        kind = message["type"]
        if self._failure is not None or self._gone:
            await asyncio.sleep(0)  # an application that only sends must not keep the event loop
            return
        if kind == "http.response.start":
            if self._head or self._stream or self._sent or self._response:
                raise RuntimeError("the ASGI application started its response twice")
            self._head = message["status"], response_headers(message.get("headers", ()))
        elif kind == "http.response.body":
            try:
                await self._send_body(message.get("body", b""), message.get("more_body", False))
            except ConnectionClosedError as exc:
                self._failure = exc
                self._wake()
        else:
            raise RuntimeError(f"unexpected ASGI message {kind!r} for an HTTP request")

    async def _send_body(self, body: Any, more: bool) -> None:
        if (sent := self._sent) is not None:
            if body:
                raise RuntimeError("the ASGI application sent more than its Content-Length")
            if not more:
                self._sent = None
                self._end(sent)
            return
        stream = self._stream
        if stream is None:
            if self._head is None:
                what = (
                    "sent a body before http.response.start" if self._response is None else "went on after its response"
                )
                raise RuntimeError(f"the ASGI application {what}")
            status, headers = self._head
            self._head = None  # if it can't be sent, the application can start another one
            # Middlewares often pass a complete body on as one part and an empty one. Each step costs a
            # trip to the connection's thread, and the length tells that there is nothing to wait for.
            if not more or _length(headers) == len(body):
                response = Response(status=status, headers=headers, body=body)
                await self._request.respond(response)
                if more:
                    self._sent = response
                else:
                    self._end(response)
                return
            stream = AsyncStreamResponse(status=status, headers=headers)
            await stream.prepare(self._request)
            self._stream = stream
        if body:
            await stream.write(body)
        if not more:
            await stream.write_eof()
            self._stream = None
            self._end(stream)

    def _end(self, response: StreamResponse) -> None:
        self._response = response
        self._wake()

    def _wake(self) -> None:
        """End a ``receive`` that waits for the end of the response."""
        if self._ended is not None and not self._ended.done():
            self._ended.set_result(None)
