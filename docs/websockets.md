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

(websocket-origins)=
## Origins and authentication

Browsers let any site open a WebSocket to your server, and may send the user's cookies
with the handshake. CORS doesn't prevent it. What they also send is `Origin`,
the site that asks, which a script can't change. By default, wirehawk doesn't check
it. Turn the check on wherever a cookie, the client's address or its place in
your network gives access. These settings of `WebSocketConfig` work the same in
`async def` and `def` handlers:

| Setting | Meaning |
| --- | --- |
| `allowed_origins=None` | The default: every origin |
| `allowed_origins={"same-origin"}` | Only the server's own [public origin](public-origin), `request.public_origin` |
| `allowed_origins={"same-origin", "https://admin.example"}` | That and other exact origins |
| `allowed_origins={"*"}` | Every origin, also if the application's setting is stricter |
| `require_origin=True` | Refuse a handshake that has no `Origin`. The default accepts it |

A handshake that isn't allowed gets a 403, and so does one with several `Origin`
headers. `Origin: null`, which sandboxed frames send, is never the same origin.

### The same origin behind a proxy

The scheme, host and port must all match the address in the browser. Behind a
proxy that ends TLS, that is `https://app.example`, while the connection is
`http://10.0.0.5:8080`. Tell the server its
[public origin](public-origin): set `ServerConfig.public_origin`, or `forwarded_origin` with
`trusted_proxies` if there are several addresses. If you set neither, the scheme and
`Host` of the connection count, and behind such a proxy browsers get a 403.
With `forwarded_origin`, headers from which no public origin can be read are
answered with 400, unless the handshake has no `Origin` or a listed one.

Also set `public_origin` for a server that clients reach directly but that trusts its network,
such as one on `localhost`. Otherwise a site whose host name resolves to your server's address
(DNS rebinding) names itself in both `Origin` and `Host`, and passes.

### Handshakes without an `Origin`

Browsers always send `Origin` with a WebSocket handshake. Without one, the client is
a script, an app or a device, or a proxy removed the header.

- **Browsers with cookies:** set `require_origin=True`. Nobody else needs the
  endpoint, and a proxy that drops the header is noticed at once instead of turning the
  check off.
- **Other clients:** leave it at the default, or set `require_origin=False` for their
  endpoint if the application requires it. Let them authenticate with a token
  rather than a cookie. With `require_origin=True` they would have to send an allowed
  `Origin` themselves (`client.websocket(url, headers={"Origin": "https://app.example"})`).

`require_origin=True` alone lets every site in: it needs `allowed_origins`, too.
Neither setting authenticates anybody. Clients other than browsers can send any
`Origin` they like.

### Authenticate before anything privileged

With a cookie or an `Authorization` header, check the user **before**
`request.websocket()`. An unknown one gets an ordinary 401, and no socket is opened:

::::{tab-set}
:::{tab-item} Async
:sync: async

```python
from wirehawk.web import Application, AsyncRequest, HTTPUnauthorized, ServerConfig, WebSocketConfig

SESSIONS = {"3f9c": "ada"}  # yours: a database, a signed cookie ...

app = Application(
    config=ServerConfig(
        public_origin="https://app.example",
        websocket=WebSocketConfig(allowed_origins={"same-origin"}, require_origin=True),
    )
)


@app.websocket("/live")
async def live(request: AsyncRequest) -> None:
    user = SESSIONS.get(request.cookies.get("sid", ""))
    if user is None:
        raise HTTPUnauthorized()
    ws = await request.websocket()
    await ws.send_json({"user": user})
    await ws.close()
```

:::

:::{tab-item} Sync
:sync: sync

```python
from wirehawk.web import Application, HTTPUnauthorized, ServerConfig, SyncRequest, WebSocketConfig

SESSIONS = {"3f9c": "ada"}  # yours: a database, a signed cookie ...

app = Application(
    config=ServerConfig(
        public_origin="https://app.example",
        websocket=WebSocketConfig(allowed_origins={"same-origin"}, require_origin=True),
    )
)


@app.websocket("/live")
def live(request: SyncRequest) -> None:
    user = SESSIONS.get(request.cookies.get("sid", ""))
    if user is None:
        raise HTTPUnauthorized()
    ws = request.websocket()
    ws.send_json({"user": user})
    ws.close()
```

:::
::::

Scripts in browsers can't set headers on a WebSocket. If yours has a token instead of a cookie, or
a device does, let it send the token as the first message. Until that is checked, the
socket belongs to a stranger: send nothing private, don't subscribe it to anything, don't act on
other messages, and set a timeout:

::::{tab-set}
:::{tab-item} Async
:sync: async

```python
import hmac

from wirehawk import WebSocketClosed
from wirehawk.web import Application, AsyncRequest, WebSocketConfig

TOKEN = b"change-me"

app = Application()
devices = WebSocketConfig(allowed_origins={"same-origin"}, require_origin=False)


@app.websocket("/device")
async def device(request: AsyncRequest) -> None:
    ws = await request.websocket(config=devices)
    try:
        token = await ws.receive_text(timeout=5)
    except (TimeoutError, WebSocketClosed):
        token = ""
    if not hmac.compare_digest(token.encode(), TOKEN):
        await ws.close(4401, "unauthorized")
        return
    await ws.send_json({"state": "on"})  # nothing private before this line
    await ws.close()
```

:::

:::{tab-item} Sync
:sync: sync

```python
import hmac

from wirehawk import WebSocketClosed
from wirehawk.web import Application, SyncRequest, WebSocketConfig

TOKEN = b"change-me"

app = Application()
devices = WebSocketConfig(allowed_origins={"same-origin"}, require_origin=False)


@app.websocket("/device")
def device(request: SyncRequest) -> None:
    ws = request.websocket(config=devices)
    try:
        token = ws.receive_text(timeout=5)
    except (TimeoutError, WebSocketClosed):
        token = ""
    if not hmac.compare_digest(token.encode(), TOKEN):
        ws.close(4401, "unauthorized")
        return
    ws.send_json({"state": "on"})  # nothing private before this line
    ws.close()
```

:::
::::

Don't put tokens in the URL, where they end up in logs. An open WebSocket outlives
a logout or an expired session: check again before sensitive actions, or close the user's
sockets when the session ends.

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

Messages that have arrived already are returned at once, whatever the
timeout. After 32 of them in a row an async `receive()` gives other tasks a
turn. While `max_queue` messages or `max_queue_bytes` (default 32 and 4 MiB)
wait to be received, the connection isn't read; it goes on once no more than
half of either is left.

## Closing states

a session ends with exactly one `CLOSE` message, whose
`close_code` and `reason` say why (the peer's close frame; 1006 when none
arrived, i.e. a lost connection, a local `abort()` or a peer that did not answer our close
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

(websocket-per-socket-settings)=
## Per-socket settings

`request.websocket(config=...)` and
`client.websocket(url, config=...)` take a `WebSocketConfig` for that
socket alone (otherwise `ServerConfig.websocket` / `ClientConfig.websocket`).
On the server, a config without `allowed_origins` keeps those of
`ServerConfig.websocket`, and one without `require_origin` keeps that setting, each on
its own. For an endpoint that every site may use, set
`allowed_origins={"*"}`, and for one that also accepts handshakes without an `Origin`
although the application requires it, `require_origin=False`. See
[origins and authentication](websocket-origins). Apart from `"*"` and
`"same-origin"`, every entry is one exact origin: patterns such as
`https://*.example` are refused with a `ValueError`, and so is a host that isn't
ASCII. Write it as browsers send it (`https://xn--...`).

The heartbeat sends a ping `ping_interval` seconds (default 20, `None`
disables it) after the session opened and after each answered ping, and fails
the session with close code 1011 ("keepalive ping timeout") when no pong
arrives within `ping_timeout` (default 20): dead peers are closed. Inbound
messages over `max_message_size` (default 4 MiB, 0 for no limit) close the
session with 1009. `ping_timeout` must be above 0. NaN, infinity and negative
durations raise `ValueError`, on the client and the server alike.

The `ping_timeout` clock starts when the automatic ping is due, even if a
stalled write keeps it in the queue. Pongs received before the ping reaches
the transport don't count, including replies to a manual `ping()`. With the
defaults, a queued ping can therefore end the session with 1011 before the
[write timeout](#websocket-write-timeout) expires. If reading is paused when the
timer expires, because the receive queue was full, wirehawk waits another
`ping_timeout`: a pong may be waiting unread.

(websocket-write-timeout)=
### Write timeout

A write that takes longer than `write_timeout` seconds ends the WebSocket with
close code 1006 ("write timeout"). The default is 30 seconds. Set it to
`None` or 0 to disable it. Negative values raise `ValueError` on both clients
and servers. Every pending `send_*()` raises `ConnectionClosedError`. On
HTTP/1.1 the connection closes. On HTTP/2 and HTTP/3 the reset affects only
the WebSocket stream.

The deadline covers the whole write, even if the peer keeps making progress.
Up to 64 messages can share a write and its deadline. Messages queued during
a write wait for the next one, which has its own deadline. For large messages
to slow peers, raise both `write_timeout` and `ping_timeout`, or send smaller
messages one at a time. The server's `ServerTimeouts.write` timer resets on
progress.

On timeout, wirehawk drops queued messages and wakes waiting senders and
receivers. The transport can still reference the active write's buffers and
session state until it reports completion. Allow for this memory when sizing
messages and setting `max_connections`.

- On HTTP/1.1, closing the connection cancels the outstanding write.
- On HTTP/2, the reset may wait for the peer to resume reading or for the
  connection to close. A stalled connection can last until
  `ServerTimeouts.write` expires, or longer if another response on the
  connection has a longer `write_timeout`.
- On HTTP/3, the transport may need to wait for the peer to acknowledge
  the reset or for the connection to end. If the peer disappears, this can
  take until the QUIC idle timeout (`HTTP3Config.idle_timeout`, 30 seconds
  by default, or the peer's timeout if shorter).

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
