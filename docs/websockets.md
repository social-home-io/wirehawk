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

`request.websocket(headers=)` adds headers to that upgrade (not `Sec-WebSocket-Accept`, `-Protocol` or `-Extensions`, which
the server negotiates: a `ValueError`), in both forms: a mapping, or pairs to repeat a name such
as `Set-Cookie`.

To keep room for other requests, [limit how many are open](server-websocket-limit) with
`ServerLimits(max_websockets=)`. `server.websocket_count` tells how many there are.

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
[`allowed_hosts`](allowed-hosts) refuses all requests of such a site.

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
a logout or an expired session: check again before sensitive actions, or
[close the session's sockets](ending-sessions) when it ends.

(websocket-login)=
### A login by message, with limits

A server whose clients all log in by message, as Home Assistant's do, has to bound what a
stranger can make it do between the upgrade and the login. The example below is a complete
endpoint of that kind. It logs a client in with a token, runs commands only for users who
are logged in, some of them only for administrators, and sends events to those who
subscribed. Save it as `api.py`, add `app.run()` and adapt the tokens and the commands.

::::{tab-set}
:::{tab-item} Async
:sync: async

```python
import asyncio
import hashlib
from collections.abc import Callable
from typing import Any

from wirehawk import WebSocketError, WirehawkError
from wirehawk.json import dumps, loads
from wirehawk.web import (
    Application,
    AsyncRequest,
    BanList,
    HTTPForbidden,
    HTTPTooManyRequests,
    LoginProtection,
    RateLimiter,
    WebSocketConfig,
    WSMsgType,
)
from wirehawk.websocket import AsyncWebSocket

LOGIN_SECONDS = 10  # from the upgrade to the login message
LOGIN_BYTES = 4096  # the largest message a stranger may send
SESSION_BYTES = 1024 * 1024  # and a user
OUTBOX = 256  # messages a client may be behind before it is dropped

#: The SHA-256 of each access token: the user, and whether they are an administrator. Yours: a database.
TOKENS = {
    hashlib.sha256(b"token-of-ada").hexdigest(): ("ada", True),
    hashlib.sha256(b"token-of-bob").hexdigest(): ("bob", False),
}

app = Application(
    login_protection=LoginProtection(
        networks=RateLimiter(20, 15 * 60),
        accounts=RateLimiter(5, 15 * 60),
        bans=BanList(strikes=30, window=3600),
    )
)
strangers = WebSocketConfig(max_message_size=LOGIN_BYTES)


class Connection:
    """The socket of a user who is logged in. One task writes to it, from a queue with a limit."""

    def __init__(self, ws: AsyncWebSocket, user: str, admin: bool) -> None:
        self.ws, self.user, self.admin = ws, user, admin
        self.outbox: asyncio.Queue[bytes] = asyncio.Queue(OUTBOX)

    def send(self, payload: bytes) -> None:
        """Queue a message that is already encoded. A client that is OUTBOX messages behind is dropped."""
        try:
            self.outbox.put_nowait(payload)
        except asyncio.QueueFull:
            self.ws.abort()

    async def write(self) -> None:
        try:
            while True:
                await self.ws.send_text(await self.outbox.get())
        except WirehawkError:
            self.ws.abort()  # a write timeout or a lost connection: the handler's loop ends


subscribers: set[Connection] = set()


def publish(event: Any) -> None:
    """Send an event to every subscriber. It is encoded once, and waits for nobody."""
    payload = dumps({"type": "event", "event": event})
    for connection in subscribers:
        connection.send(payload)


def ping(connection: Connection, message: dict[str, Any]) -> Any:
    return "pong"


def subscribe_events(connection: Connection, message: dict[str, Any]) -> Any:
    subscribers.add(connection)
    return None


def fire_event(connection: Connection, message: dict[str, Any]) -> Any:
    publish({"data": message.get("data"), "by": connection.user})
    return None


#: Each command: its function, and whether only administrators may call it.
COMMANDS: dict[str, tuple[Callable[[Connection, dict[str, Any]], Any], bool]] = {
    "ping": (ping, False),
    "subscribe_events": (subscribe_events, False),
    "fire_event": (fire_event, True),
}


def run(connection: Connection, message: Any) -> dict[str, Any]:
    """The answer to one message of a user who is logged in."""
    if not isinstance(message, dict) or not isinstance(message.get("type"), str):
        return {"type": "result", "success": False, "error": "invalid_format"}
    answer = {"id": message.get("id"), "type": "result"}
    command = COMMANDS.get(message["type"])
    if command is None:
        return {**answer, "success": False, "error": "unknown_command"}
    function, admins_only = command
    if admins_only and not connection.admin:
        return {**answer, "success": False, "error": "unauthorized"}
    return {**answer, "success": True, "result": function(connection, message)}


async def login(request: AsyncRequest, ws: AsyncWebSocket) -> Connection | None:
    """The user of the first message. ``None``: there is none, and the socket is closed."""
    await ws.send_json({"type": "auth_required"})
    try:
        message = loads(await ws.receive_text(timeout=LOGIN_SECONDS))
    except TimeoutError:
        await ws.close(4408, "login timeout")
        return None
    except (WebSocketError, ValueError):
        # The client left, sent more than LOGIN_BYTES (which ended the session with 1009), or no JSON.
        await ws.close(4400, "login expected")
        return None
    token = message.get("access_token") if isinstance(message, dict) and message.get("type") == "auth" else None
    if not isinstance(token, str):
        await ws.close(4400, "login expected")  # no credentials: there is nothing to count
        return None
    try:
        with request.login_attempt(None) as attempt:  # a token names no account: the network is limited
            known = TOKENS.get(hashlib.sha256(token.encode(errors="replace")).hexdigest())
            if known is None:
                attempt.failed()
            else:
                attempt.succeeded()
    except HTTPTooManyRequests:
        await ws.close(4429, "too many attempts")
        return None
    except HTTPForbidden:
        await ws.close(4403, "banned")
        return None
    if known is None:
        await ws.send_json({"type": "auth_invalid"})
        await ws.close(4401, "unauthorized")
        return None
    ws.set_max_message_size(SESSION_BYTES)  # before the answer that lets the client send more
    await ws.send_json({"type": "auth_ok"})
    return Connection(ws, *known)


@app.websocket("/api/websocket")
async def api(request: AsyncRequest) -> None:
    ws = await request.websocket(config=strangers)
    connection = await login(request, ws)
    if connection is None:
        return
    writer = asyncio.ensure_future(connection.write())
    try:
        async for msg in ws:
            if msg.type is not WSMsgType.TEXT:
                await ws.close(1003, "text expected")
                break
            try:
                message = msg.json()
            except ValueError:
                message = None
            connection.send(dumps(run(connection, message)))
    finally:
        subscribers.discard(connection)
        writer.cancel()
```

:::

:::{tab-item} Sync
:sync: sync

```python
import hashlib
import queue
import threading
from collections.abc import Callable
from typing import Any

from wirehawk import WebSocketError, WirehawkError
from wirehawk.json import dumps, loads
from wirehawk.web import (
    Application,
    BanList,
    HTTPForbidden,
    HTTPTooManyRequests,
    LoginProtection,
    RateLimiter,
    SyncRequest,
    WebSocketConfig,
    WSMsgType,
)
from wirehawk.websocket import SyncWebSocket

LOGIN_SECONDS = 10  # from the upgrade to the login message
LOGIN_BYTES = 4096  # the largest message a stranger may send
SESSION_BYTES = 1024 * 1024  # and a user
OUTBOX = 256  # messages a client may be behind before it is dropped

#: The SHA-256 of each access token: the user, and whether they are an administrator. Yours: a database.
TOKENS = {
    hashlib.sha256(b"token-of-ada").hexdigest(): ("ada", True),
    hashlib.sha256(b"token-of-bob").hexdigest(): ("bob", False),
}

app = Application(
    login_protection=LoginProtection(
        networks=RateLimiter(20, 15 * 60),
        accounts=RateLimiter(5, 15 * 60),
        bans=BanList(strikes=30, window=3600),
    )
)
strangers = WebSocketConfig(max_message_size=LOGIN_BYTES)


class Connection:
    """The socket of a user who is logged in. One thread writes to it, from a queue with a limit."""

    def __init__(self, ws: SyncWebSocket, user: str, admin: bool) -> None:
        self.ws, self.user, self.admin = ws, user, admin
        self.outbox: queue.Queue[bytes | None] = queue.Queue(OUTBOX)

    def send(self, payload: bytes | None) -> None:
        """Queue a message that is already encoded. A client that is OUTBOX messages behind is dropped.

        ``None`` ends :meth:`write`.
        """
        try:
            self.outbox.put_nowait(payload)
        except queue.Full:
            self.ws.abort()

    def write(self) -> None:
        try:
            while (payload := self.outbox.get()) is not None:
                self.ws.send_text(payload)
        except WirehawkError:
            self.ws.abort()  # a write timeout or a lost connection: the handler's loop ends


subscribers: set[Connection] = set()
subscribers_lock = threading.Lock()


def publish(event: Any) -> None:
    """Send an event to every subscriber. It is encoded once, and waits for nobody."""
    payload = dumps({"type": "event", "event": event})
    with subscribers_lock:
        for connection in subscribers:
            connection.send(payload)


def ping(connection: Connection, message: dict[str, Any]) -> Any:
    return "pong"


def subscribe_events(connection: Connection, message: dict[str, Any]) -> Any:
    with subscribers_lock:
        subscribers.add(connection)
    return None


def fire_event(connection: Connection, message: dict[str, Any]) -> Any:
    publish({"data": message.get("data"), "by": connection.user})
    return None


#: Each command: its function, and whether only administrators may call it.
COMMANDS: dict[str, tuple[Callable[[Connection, dict[str, Any]], Any], bool]] = {
    "ping": (ping, False),
    "subscribe_events": (subscribe_events, False),
    "fire_event": (fire_event, True),
}


def run(connection: Connection, message: Any) -> dict[str, Any]:
    """The answer to one message of a user who is logged in."""
    if not isinstance(message, dict) or not isinstance(message.get("type"), str):
        return {"type": "result", "success": False, "error": "invalid_format"}
    answer = {"id": message.get("id"), "type": "result"}
    command = COMMANDS.get(message["type"])
    if command is None:
        return {**answer, "success": False, "error": "unknown_command"}
    function, admins_only = command
    if admins_only and not connection.admin:
        return {**answer, "success": False, "error": "unauthorized"}
    return {**answer, "success": True, "result": function(connection, message)}


def login(request: SyncRequest, ws: SyncWebSocket) -> Connection | None:
    """The user of the first message. ``None``: there is none, and the socket is closed."""
    ws.send_json({"type": "auth_required"})
    try:
        message = loads(ws.receive_text(timeout=LOGIN_SECONDS))
    except TimeoutError:
        ws.close(4408, "login timeout")
        return None
    except (WebSocketError, ValueError):
        # The client left, sent more than LOGIN_BYTES (which ended the session with 1009), or no JSON.
        ws.close(4400, "login expected")
        return None
    token = message.get("access_token") if isinstance(message, dict) and message.get("type") == "auth" else None
    if not isinstance(token, str):
        ws.close(4400, "login expected")  # no credentials: there is nothing to count
        return None
    try:
        with request.login_attempt(None) as attempt:  # a token names no account: the network is limited
            known = TOKENS.get(hashlib.sha256(token.encode(errors="replace")).hexdigest())
            if known is None:
                attempt.failed()
            else:
                attempt.succeeded()
    except HTTPTooManyRequests:
        ws.close(4429, "too many attempts")
        return None
    except HTTPForbidden:
        ws.close(4403, "banned")
        return None
    if known is None:
        ws.send_json({"type": "auth_invalid"})
        ws.close(4401, "unauthorized")
        return None
    ws.set_max_message_size(SESSION_BYTES)  # before the answer that lets the client send more
    ws.send_json({"type": "auth_ok"})
    return Connection(ws, *known)


@app.websocket("/api/websocket")
def api(request: SyncRequest) -> None:
    ws = request.websocket(config=strangers)
    connection = login(request, ws)
    if connection is None:
        return
    writer = threading.Thread(target=connection.write)
    writer.start()
    try:
        for msg in ws:
            if msg.type is not WSMsgType.TEXT:
                ws.close(1003, "text expected")
                break
            try:
                message = msg.json()
            except ValueError:
                message = None
            connection.send(dumps(run(connection, message)))
    finally:
        with subscribers_lock:
            subscribers.discard(connection)
        connection.send(None)  # the writer sends what is queued before it, and ends
        writer.join()
```

:::
::::

The async example cancels its writer when the connection ends. The sync example
signals its writer to stop after the queued messages. Neither guarantees delivery
of outstanding replies after the socket closes.

What bounds a stranger:

| Bound | Where | What happens beyond it |
| --- | --- | --- |
| Time | `receive_text(timeout=LOGIN_SECONDS)` | Close code 4408. The one timeout is the deadline of the login, because the handler reads one message before it. |
| Messages | The first message must be the login | Close code 4400 for anything else: no JSON, no `access_token`, a binary message. Nothing else is read from a stranger. |
| Size | `WebSocketConfig(max_message_size=LOGIN_BYTES)` | The session ends with 1009 if a message exceeds the limit, including during decompression. |
| Guesses | [`request.login_attempt()`](login-protection) | Close code 4429 when the client's network has used up its attempts, 4403 when it is banned. A wrong token is `attempt.failed()`: it counts, and it is a strike. |

- The handler is past the upgrade, so `HTTPTooManyRequests` and `HTTPForbidden` can't become
  responses any more: catch them and close with a code of yours. With
  [`BanScope.APPLICATION`](ban-scope), the default, a banned client doesn't get as far as
  the upgrade: it gets a 403.
- A message without credentials opens no attempt, so it counts nowhere. Only a token that
  was checked and is wrong does.
- A token names no account, so the attempt is opened with `None`, and only the network is
  limited. For a user name and a password, pass the name, as a [login form](login-protection)
  does.
- `ws.set_max_message_size(SESSION_BYTES)` raises the limit for the user. Call it before you
  send the answer to the login: what the client sends once it has that answer is under the
  new limit. See [per-socket settings](websocket-per-socket-settings).
- `LOGIN_SECONDS` holds a handler, and in the sync form a thread, for each stranger that
  sends nothing. `ServerConfig.max_connections` bounds how many there are.
- Commands are looked up in one table that says who may call each. A command that is not in
  it is refused, and so is one for administrators from another user: `run()` is the only
  way to a command, and it runs only after `login()` returned a user.
- Answers and events take the same queue, so they reach the client in order. The queue is
  the bound for [clients that read slowly](websocket-broadcast).
- In the sync form, each socket takes a handler thread and a thread that writes. Set
  `ExecutionConfig.handler_threads` to the number of sockets you expect.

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

A handshake counts towards the client's
[connection limits](client-connection-limit) and waits for a connection if they are
reached, for at most `Timeout(pool=)`; then it raises `PoolTimeout`. Once the WebSocket is
open, it doesn't count any more. A handshake always needs a connection of its own. So if
the limits are used up by long responses, a WebSocket has to wait for one of them, also
over HTTP/2, where other requests can still share their connection.

`Limits(max_websockets=)` [limits how many are open](client-websocket-limit). One more
raises `WebSocketLimitError` at once.

With [`unix_path=`](client-unix-socket) the client opens its WebSockets over a
Unix domain socket; `ws://host/path` then gives the `Host` header and the path.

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

## Sending

`send_text()` takes a `str`, or bytes that are its UTF-8 encoding (`bytes`, `bytearray` or
`memoryview`). The peer receives a text message either way. Bytes that are not UTF-8 raise
`ValueError`, and nothing is sent: a text message that isn't UTF-8 would make the peer end
the session with 1007. `send_bytes()` sends a binary message, and `send_json(obj)` encodes
`obj` and sends it as text, or as binary with `binary=True`. All of them work the same in
both forms.

A `send_*()` queues its message, and waits until it is written only when more than 64 KiB
would wait. One message of up to 256 KiB is also queued when nothing else waits. A peer that
reads slowly therefore slows its sender down, and little piles up in memory behind it.
[Concurrent senders](websocket-concurrent-senders) has the details. A send that is
cancelled (async) may still be written.

(websocket-broadcast)=
### Sending one message to many sockets

Encode the message once and send the bytes to every socket. `send_json()` would encode it
again for each:

```python
from wirehawk.json import dumps

payload = dumps({"type": "event", "event": event})
for ws in sockets:
    await ws.send_text(payload)  # sync: ws.send_text(payload)
```

With 30 sockets, that saves about a third of the time for an event of 400 bytes, and about three
quarters for one of 16 or 64 KiB. Sockets that get the same object one after the other also share
one copy of it in memory. The copy of the last message over 4 KiB, of at most 256 KiB for the whole
process, stays in memory until the next one is queued. [Performance](websocket-fanout) has the numbers.

The loop above waits for each socket in turn, so one client that doesn't read holds up all
the others, until its [write timeout](websocket-write-timeout) ends it. Where that matters,
give each socket a queue with a limit and one task or thread that writes from it, and drop a
socket whose queue is full, as `Connection` does in the [login example](websocket-login).
The queue is then the most a slow client can hold in memory: its length times the size of
your largest message.

Compression is per socket: with `permessage-deflate`, each socket compresses the message
itself, however it was encoded.

(websocket-concurrent-senders)=
## Concurrent senders

any number of tasks (async) or threads (sync) may
call `send_text()` / `send_bytes()` / `send_json()` / `ping()` on one
socket at the same time, e.g. a fan-out manager writing to every session
of a user. Each message is queued whole on the connection's I/O thread
and written as one frame: messages never interleave, and the messages of
one sender arrive in the order it sent them.

A `send_*()` returns once its message is queued, as long as no more than
64 KiB wait to be written. A larger message, of up to 256 KiB, is queued when nothing else
waits on that socket. Otherwise a send waits until its message is written, so a
slow peer slows the sender down. `ping()` always waits. So up to 256 KiB can wait in memory
behind a peer that doesn't read, besides the message of each sender that waits: count with that
for every client of a broadcast. When the connection is
lost, messages that were queued are lost with it, as are those the system hadn't
delivered: the next `send_*()` raises `ConnectionClosedError` or
`WebSocketClosed`, and `receive()` returns `CLOSE`. An application that must know
that a message arrived needs an answer from the peer.

`close()` sends what is queued first, at most for `close_timeout`; so does closing
the client, and a server's handler that returns. That can be 256 KiB: with the default of
5 seconds, a peer that reads less than about 50 KB a second may not get all of it. `abort()` drops it, and so does a
program that ends without closing the socket or its client: use `with` or
`async with`. After 32 sends in a row that didn't wait, an async one gives other
tasks a turn.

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
`https://*.example` are refused with a `ValueError`. Origins are normalized as in [`CORSConfig`](cors.md): lower
case, IDNA, no default port.

`ws.set_max_message_size(size)` changes `max_message_size` of an open session, in bytes,
with 0 for no limit. It is the same call in both forms, and waits for nothing. The new limit
applies when the I/O thread parses each frame, including buffered frames it has yet
to parse. Messages already in the receive queue stay there. Set the limit before
sending the reply that tells the peer it can send larger messages. Use it to give strangers a small limit and users a larger one, as the
[login example](websocket-login) does. A size outside 0 through `2**64 - 1` raises `ValueError`.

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
and servers. Every `send_*()` that waits, and every later one, raises `ConnectionClosedError`. On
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
