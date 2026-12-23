# WebSockets

Server (`request.websocket()` in `async def` and `def` handlers) and client
(`client.websocket(url)`) sockets share one API: `AsyncWebSocket` for asyncio,
`SyncWebSocket` for blocking code, with the same methods, arguments and
semantics. Their common base `WebSocket` holds the form-neutral state
(`subprotocol`, `extensions`, `closed`, `close_code`, `close_reason`,
`exception()`) for annotations that accept either form; it cannot be
instantiated.

Closing a client, including on context manager exit, closes its open
WebSockets with code 1001 (going away). This applies to both client forms.

When the server refuses an upgrade, catch `wirehawk.WebSocketHandshakeError`
(a `ProtocolError`). Its `status_code` and `headers` identify the HTTP
response, and `body` contains up to the first 16 KiB of response bytes.
For a handshake error without an HTTP refusal these fields default to
`None`, `None` and `b""`.

## Server handlers

Save this example as `echo.py` and run `python echo.py`. Both handlers echo
the first JSON message. If the client takes more than five seconds, the
handler closes the connection with application code 4408.

```python
from wirehawk.web import Application, AsyncRequest, SyncRequest, WebSocketConfig

app = Application()
config = WebSocketConfig(ping_interval=30, ping_timeout=15, max_message_size=64 * 1024)


@app.websocket("/async")
async def echo(request: AsyncRequest) -> None:
    ws = await request.websocket(config=config)
    try:
        message = await ws.receive_json(timeout=5)
    except TimeoutError:
        await ws.close(4408, "hello-timeout")
        return
    await ws.send_json(message)
    await ws.close()


@app.websocket("/sync")
def echo_sync(request: SyncRequest) -> None:
    ws = request.websocket(config=config)
    try:
        message = ws.receive_json(timeout=5)
    except TimeoutError:
        ws.close(4408, "hello-timeout")
        return
    ws.send_json(message)
    ws.close()


app.run()
```

When the handler returns, the server closes a socket it left open with 1000
and the access log shows `101`. The upgrade is the handler's response: a
`Response` (or any other response) returned after `request.websocket()` is
ignored the same way, in `async def` and `def` handlers alike.

## Client connections

Run this in a second terminal. Each client should print `{'hello': 'Ada'}`.

```python
import asyncio

from wirehawk.client import AsyncClient, SyncClient

with SyncClient() as client:
    with client.websocket("ws://127.0.0.1:8080/sync") as ws:
        ws.send_json({"hello": "Ada"})
        print(ws.receive_json(timeout=5))


async def main():
    async with AsyncClient() as client:
        async with await client.websocket("ws://127.0.0.1:8080/async") as ws:
            await ws.send_json({"hello": "Ada"})
            print(await ws.receive_json(timeout=5))


asyncio.run(main())
```

The handshake never takes credentials from the URL, neither from `ws://` or
`wss://` nor from `http://` or `https://` ones: `user:password@` is left out and
no `Authorization` header is made from it. Pass the header yourself:
`client.websocket(url, headers={"Authorization": "Bearer ..."})`.

For longer sessions, use `async for msg in ws` or `for msg in ws`. Iteration
ends on `CLOSE`, `CLOSING`, `CLOSED` or `ERROR`. Check `ws.exception()` and
`ws.close_code` afterward to diagnose failures.

## Receiving

`receive()`, `receive_text()`, `receive_bytes()` and
`receive_json()` take `timeout=` (seconds; `None`, `inf` or more than
1e9 wait forever; negative or NaN raise `ValueError`). On expiry they raise
`TimeoutError` (the same class as `asyncio.TimeoutError`); the socket stays
open and a message arriving at that moment is kept for the next call.
Cancelling an async `receive()` (`asyncio.wait_for`, task cancellation) or
interrupting a sync one (Ctrl-C) never loses a message either. One task or
thread receives at a time: a second concurrent `receive()` gets an `ERROR`
message.

## Closing states

a session ends with exactly one `CLOSE` message, whose
`close_code` and `reason` say why (the peer's close frame; 1006 when none
arrived, i.e. a lost connection or a peer that did not answer our close
frame within `close_timeout`; 1002, 1007, 1009 or 1011 for a protocol
error, an oversized message or a missed pong). Later receives return
`CLOSED` (same code and reason). A `receive()` waiting in another task or
thread when `close()` starts, or started while it runs, returns `CLOSING`;
the closing side's `close()` consumes the peer's `CLOSE`. As in aiohttp,
the fifth receive answered `CLOSING`/`CLOSED` raises `WebSocketClosed`
(and an async one yields to the event loop first), so a loop that only
looks for `CLOSE` ends instead of spinning. `receive_text()` & co. raise
`WebSocketClosed` for all three. `ERROR` is only for misuse (concurrent
receives).

## State

`closed` (true once `close()` started or the session ended),
`close_code` and `close_reason` (`None` while open; the peer's code and
reason once its close frame arrived, else ours or the failure's), and
`exception()`: a `WebSocketError` naming the failure that ended the session
(protocol error, oversized message, missed pong, lost connection, close
handshake timeout, stalled write), or `None` after an orderly close from
either side or a local `abort()`.

## `close(code=1000, reason="")`

sends `code` with `reason` (`str`, or
UTF-8 `bytes`) and waits for the peer's close frame, at most
`close_timeout`. Allowed codes (RFC 6455 §7.4) are 1000-1003, 1007-1014 and
the application range 3000-4999 (e.g. 4401); the reserved 1004, 1005, 1006
and 1015, other values and a reason over 123 bytes of UTF-8 raise
`ValueError`, even on a closed socket. Closing a closed or closing socket
is a no-op. `wirehawk.websocket.validate_close()` runs the same check.
A received close frame is echoed with its code and reason.

## Concurrent senders

any number of tasks (async) or threads (sync) may
call `send_text()` / `send_bytes()` / `send_json()` / `ping()` on one
socket at the same time, e.g. a fan-out manager writing to every session
of a user. Each message is queued whole on the connection's I/O thread
and written as one frame: messages never interleave, and the messages of
one sender arrive in the order it sent them.

## Per-socket settings

`request.websocket(config=...)` and
`client.websocket(url, config=...)` take a `WebSocketConfig` for that
socket alone (otherwise `ServerConfig.websocket` / `ClientConfig.websocket`).
The heartbeat sends a ping `ping_interval` seconds (default 20, `None`
disables it) after the session opened and after each answered ping, and fails
the session with close code 1011 ("keepalive ping timeout") when no pong
arrives within `ping_timeout` (default 20): dead peers are closed. Inbound
messages over `max_message_size` (default 4 MiB, 0 for no limit) close the
session with 1009. `ping_timeout` must be above 0. NaN, infinity and negative
durations raise `ValueError`, on the client and the server alike.

`ping_timeout` counts from the moment the ping is due, even if the ping can't
go out yet because an earlier write stalls. A pong that arrives before the
ping was handed to the connection doesn't answer it, whether the peer sent it
unasked or in reply to a `ping()` of yours. So a session whose write stalls
for longer than `ping_timeout` after a ping came due ends with 1011, although
the peer still sends pongs. That is intended: they show that the peer sends,
not that it takes anything. With the defaults this can happen before the
[write timeout](#websocket-write-timeout) (20 and 30 seconds). While your side
is behind with `receive()` and reading is paused, the session doesn't end this
way: the pong may be waiting unread.

(websocket-write-timeout)=
### Write timeout

A write that takes longer than `write_timeout` seconds (default 30, `None` or
0 disables it, a negative value raises `ValueError`) ends the WebSocket with close code 1006 ("write timeout"). Every
`send_*()` that still waits then raises `ConnectionClosedError`. On HTTP/1.1
the connection is closed. On HTTP/2 and HTTP/3 only the WebSocket's stream is
reset, and the other requests on the connection go on.

It is a deadline for the whole write, not for a pause in it: a peer that reads
all the time, but too slowly, is cut off as well. One write takes a message
or, if several are waiting, up to 64 of them at once, and they share one
deadline. Messages sent meanwhile wait for the next write, which has its own.
For large messages to slow peers, raise it, and `ping_timeout` with it, or send
smaller messages one after the other. For `ServerTimeouts.write`, on the other
hand, any progress counts.

The timeout bounds how long your code waits, not how long the memory is in use.
Every waiting `send_*()` fails and a waiting `receive()` returns at once, and
messages that were still queued are dropped. The write that timed out keeps its
buffers, up to 64 messages, and the session's internal state until the
connection reports that it is done with them, because it may still read them:

- On HTTP/1.1 that is at once, since the connection is closed.
- On HTTP/2 it is when the stream's reset has been sent. If the connection
  itself is stuck, because the peer reads nothing at all, that waits until the
  peer reads again or the server closes the connection: after
  `ServerTimeouts.write`, or later if another response on the connection has a
  longer `write_timeout`.
- On HTTP/3 it is when the peer has acknowledged the reset or the connection
  ends. A peer that vanished acknowledges nothing, so this can take until the
  QUIC idle timeout (`HTTP3Config.idle_timeout`, 30 seconds by default, or the
  peer's if that is shorter).

Take this into account when you size `max_message_size`, your own messages and
`max_connections` for peers that may stall.

What is left without a `write_timeout` depends on the HTTP version that
carries a server's WebSocket:

- On HTTP/1.1, nothing bounds a write to a peer that stopped reading, except
  the heartbeat: the next ping waits behind that write and gets no answer.
- On HTTP/2 and HTTP/3, the WebSocket is one stream of a connection, and the
  server's [write timeout](#timeouts) (`ServerTimeouts.write`, 60 seconds by
  default) still ends it when the peer takes nothing for that long. On HTTP/3,
  the `write_timeout` of the WebSocket's route, if it has one
  (`app.add_route("*", path, handler, write_timeout=...)`), replaces the
  server's. On HTTP/2 the server's applies in any case.
