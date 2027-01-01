"""One WebSocket of an ASGI application."""

from __future__ import annotations

import asyncio
from typing import Any, Final

from wirehawk.exceptions import ConnectionClosedError, WirehawkError
from wirehawk.http import Headers
from wirehawk.web import AsyncRequest, AsyncWebSocket, HTTPException, Response, StreamResponse
from wirehawk.websocket import CloseCode, WSMsgType

from ._http import HTTPExchange, response_headers
from ._types import ASGIApp, Message, Scope

__all__ = ["WebSocketExchange"]

#: Codes that only tell how a WebSocket ended and can't be sent (RFC 6455 7.4.1). Applications get them with
#: ``websocket.disconnect``, and some close with what they got.
_UNSENDABLE: Final[dict[int, int]] = {
    1005: CloseCode.NORMAL,
    1006: CloseCode.INTERNAL_ERROR,
    1015: CloseCode.INTERNAL_ERROR,
}


class WebSocketExchange:
    """The ``receive`` and ``send`` of one WebSocket, from its handshake to its end.

    Until the application accepts it, this is an HTTP request: closing it is a
    403, and the application can send a response of its own.
    """

    __slots__ = (
        "_answered",
        "_closed",
        "_connected",
        "_disconnect",
        "_failure",
        "_gone",
        "_lost",
        "_refused",
        "_request",
        "_response",
        "_ws",
    )

    def __init__(self, request: AsyncRequest) -> None:
        self._request = request
        self._connected = False  # the application received websocket.connect
        self._answered = asyncio.Event()  # the application's answer to the handshake is through, or failed
        self._ws: AsyncWebSocket | None = None
        self._response: HTTPExchange | None = None  # the application answers with a response of its own
        self._refused: Response | None = None  # it closed before it accepted: the 403
        self._disconnect: Message | None = None  # how the WebSocket ended
        self._closed = False  # it closed
        #: Why the handshake failed: the server answers it, or the client left.
        self._failure: Exception | None = None
        self._gone = False  # the client left before the application answered the handshake
        #: The error that told the application so, when it sent something.
        self._lost: OSError | None = None

    async def run(self, app: ASGIApp, scope: Scope) -> StreamResponse | None:
        """Call ``app``; ``None`` if it accepted the WebSocket, which the server closes if it is still open."""
        try:
            await app(scope, self.receive, self.send)
        except Exception as exc:
            if self._failure is not None:
                raise self._failure from None
            if self._lost is None or (exc is not self._lost and exc.__context__ is not self._lost):
                raise
            if self._ws is not None:
                return None  # not its error: anyone can leave
        if self._failure is not None:
            raise self._failure
        if self._ws is not None:
            return None
        if self._response is not None and (self._response.ended or not self._gone):
            return self._response.result()
        if self._refused is not None and not self._gone:
            return self._refused
        if self._gone:
            self._request.abort()
            return Response()  # discarded
        raise RuntimeError("the ASGI application returned without an answer to the WebSocket handshake")

    async def receive(self) -> Message:
        if not self._connected:
            self._connected = True
            return {"type": "websocket.connect"}
        if not self._answered.is_set():
            await self._wait_answered()
        ws = self._ws
        if ws is None:
            return {"type": "websocket.disconnect", "code": int(CloseCode.ABNORMAL), "reason": ""}
        if self._disconnect is not None:
            return dict(self._disconnect)
        if not self._closed:
            message = await ws.receive()
            if message.type is WSMsgType.TEXT:
                return {"type": "websocket.receive", "text": message.data}
            if message.type is WSMsgType.BINARY:
                return {"type": "websocket.receive", "bytes": message.data}
            if message.type is WSMsgType.ERROR:
                raise RuntimeError(f"receive() of a WebSocket failed: {message.reason}")
        self._disconnect = {
            "type": "websocket.disconnect",
            "code": int(ws.close_code or CloseCode.NO_STATUS),
            "reason": ws.close_reason or "",
        }
        return dict(self._disconnect)

    async def _wait_answered(self) -> None:
        """Nothing comes before the handshake is answered, which another task may do meanwhile, or the client leaves."""
        left = asyncio.ensure_future(self._request.wait_disconnected())
        answered = asyncio.ensure_future(self._answered.wait())
        try:
            await asyncio.wait([left, answered], return_when=asyncio.FIRST_COMPLETED)
            if self._answered.is_set():
                return
            if left.result():
                self._gone = True
            else:  # it is being answered right now
                await answered
        finally:
            left.cancel()
            answered.cancel()

    async def send(self, message: Message) -> None:
        kind = message["type"]
        if self._failure is not None or self._gone:
            self._fail(self._failure)
        if kind == "websocket.send":
            await self._send(message)
        elif kind.startswith("websocket.http.response."):
            if self._ws is not None or self._refused:
                raise RuntimeError(f"unexpected ASGI message {kind!r}: the WebSocket handshake was answered before")
            if self._response is None:
                self._response = HTTPExchange(self._request)
            await self._response.send({**message, "type": kind.removeprefix("websocket.")})
            if self._response.ended:
                self._answered.set()
        elif kind == "websocket.accept":
            await self._accept(message)
        elif kind == "websocket.close":
            await self._close(message)
        else:
            raise RuntimeError(f"unexpected ASGI message {kind!r} for a WebSocket")

    def _fail(self, cause: Exception | None) -> None:
        self._lost = error = ConnectionResetError("the WebSocket is closed")
        raise error from cause

    async def _accept(self, message: Message) -> None:
        if self._ws is not None or self._refused or self._response is not None:
            raise RuntimeError("the ASGI application answered the WebSocket handshake twice")
        chosen = message.get("subprotocol")
        try:
            self._ws = await self._request.websocket(
                subprotocols=[chosen] if chosen else [], headers=Headers(response_headers(message.get("headers") or ()))
            )
        except (ConnectionClosedError, HTTPException) as exc:
            # The server's answer, such as the 403 for an origin that isn't allowed, or nobody is left.
            self._failure = exc
            self._answered.set()
            self._fail(exc)
        self._answered.set()

    async def _close(self, message: Message) -> None:
        if self._refused or self._closed or self._response is not None:
            raise RuntimeError("the ASGI application closed the WebSocket twice")
        ws = self._ws
        if ws is None:
            self._refused = Response(status=403)
            try:
                await self._request.respond(self._refused)  # the client need not wait for the application to return
            except ConnectionClosedError:
                self._gone = True
            finally:  # also if it failed: no other answer follows
                self._answered.set()
            return
        code: int | None = message.get("code")
        if code is None:
            code = CloseCode.NORMAL
        self._closed = True
        try:
            await ws.close(_UNSENDABLE.get(code, code), message.get("reason") or "")
        except (TypeError, ValueError):  # not a code, or the reason is too long: nothing was sent
            self._closed = False
            raise

    async def _send(self, message: Message) -> None:
        ws = self._ws
        if ws is None:
            raise RuntimeError("the ASGI application sent a message before websocket.accept")
        if self._closed:
            raise RuntimeError("the ASGI application sent a message after websocket.close")
        data: Any = message.get("bytes")
        try:
            if data is not None:
                await ws.send_bytes(data)
            else:
                await ws.send_text(message["text"])
        except WirehawkError as exc:
            self._fail(exc)
