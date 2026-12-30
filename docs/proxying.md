# Passing requests on to another server

`ProxyResponse` answers a request with the answer of another HTTP server, and
passes WebSockets on. Use it
to put applications behind yours: under one address, one TLS certificate and one
login.

::::{tab-set}
:::{tab-item} Async
:sync: async

```python
from wirehawk.client import AsyncClient
from wirehawk.web import Application, AsyncRequest, HTTPNotFound, ProxyResponse

app = Application()
client = AsyncClient(trust_env=False)
ADDONS = {"notes": "http://127.0.0.1:8099", "music": "http://127.0.0.1:8100/ui"}


@app.route("*", "/addon/{name}/{path:.*}")
async def addon(request: AsyncRequest) -> ProxyResponse:
    url = ADDONS.get(request.match_info["name"])
    if url is None:
        raise HTTPNotFound()
    return ProxyResponse(
        client,
        url,
        path=request.match_info["path"],
        set_headers={"X-Remote-User": "ada"},
        remove_headers=["Cookie"],
    )


app.run()
```
:::
:::{tab-item} Sync
:sync: sync

```python
from wirehawk.client import SyncClient
from wirehawk.web import Application, HTTPNotFound, ProxyResponse, SyncRequest

app = Application()
client = SyncClient(trust_env=False)
ADDONS = {"notes": "http://127.0.0.1:8099", "music": "http://127.0.0.1:8100/ui"}


@app.route("*", "/addon/{name}/{path:.*}")
def addon(request: SyncRequest) -> ProxyResponse:
    url = ADDONS.get(request.match_info["name"])
    if url is None:
        raise HTTPNotFound()
    return ProxyResponse(
        client,
        url,
        path=request.match_info["path"],
        set_headers={"X-Remote-User": "ada"},
        remove_headers=["Cookie"],
    )


app.run()
```
:::
::::

Your handler decides where a request goes and what is added to it. The bodies
then move from connection to connection on the native I/O threads, in both
directions, without passing through Python. At most a few chunks are held: if
one side is slow, the other is slowed down.

`ProxyResponse` works the same in both kinds of handlers. A `def` handler needs
a `SyncClient`, and one thread waits until the response was sent. An upstream that
is slow, or an event stream, keeps that thread: once all are taken, requests to
other upstreams wait, too. Prefer `async def` with an `AsyncClient` for such upstreams
and for those you don't trust. Create the
client once and share it: it keeps the connections to the upstream open. Its
TLS, proxy, HTTP version, retry and
[address](destinations.md) settings apply. Its default headers, cookies, `auth`
and redirects don't: those belong to the browser and the upstream.

The client's `resolver` and `address_filter` see the
[context variables](requests.md#current-request) of the request, such as the
tenant that a login has set.

(proxy-unix-upstream)=
## An upstream on a Unix domain socket

An upstream on the same machine can listen on a Unix domain socket instead of a
port: an add-on, a supervisor, a sidecar. Give it a client of its own with
[`unix_path=`](client-unix-socket). `url` then only says how to ask: its scheme,
the `Host` to send and a path prefix. Requests, streamed bodies and WebSockets
are passed on as to any other upstream.

::::{tab-set}
:::{tab-item} Async
:sync: async

```python
from wirehawk.client import AsyncClient
from wirehawk.web import Application, AsyncRequest, ProxyResponse

app = Application()
# One client per socket: each keeps the connections to its upstream open.
notes = AsyncClient(unix_path="/run/addons/notes.sock", trust_env=False)


@app.route("*", "/addon/notes/{path:.*}")
async def addon(request: AsyncRequest) -> ProxyResponse:
    # HTTP and WebSocket handshakes alike: "*" covers both.
    return ProxyResponse(notes, "http://notes.addon", path=request.match_info["path"])


app.run()
```
:::
:::{tab-item} Sync
:sync: sync

```python
from wirehawk.client import SyncClient
from wirehawk.web import Application, ProxyResponse, SyncRequest

app = Application()
# One client per socket: each keeps the connections to its upstream open.
notes = SyncClient(unix_path="/run/addons/notes.sock", trust_env=False)


@app.route("*", "/addon/notes/{path:.*}")
def addon(request: SyncRequest) -> ProxyResponse:
    # HTTP and WebSocket handshakes alike: "*" covers both.
    return ProxyResponse(notes, "http://notes.addon", path=request.match_info["path"])


app.run()
```
:::
::::

A browser that opens `wss://your.host/addon/notes/live` gets the WebSocket of
`/live` on the socket; the upstream is asked over HTTP/1.1, as always. If the
socket file is missing or nobody listens on it, the answer is a 502. A redirect
of the upstream is passed on to the browser as it is, so the
[rule for redirects](client-unix-socket) of such a client doesn't come into
play. The upstream sees `::` as the address of its peer; `X-Forwarded-For`
carries the browser's.

## Arguments

| | |
| --- | --- |
| `client` | An `AsyncClient` or a `SyncClient` |
| `url` | Where to: `http://` or `https://`, a host, and a path to put before `path` |
| `path` | The path to ask for, decoded, as in `request.match_info`. Default: the path of the request |
| `set_headers` | Headers to send upstream, in place of the client's. Text outside ASCII is sent as UTF-8 |
| `remove_headers` | Names of headers not to send upstream |
| `credentials` | A [`ProxyCredentials`](proxy-credentials): the logins and cookies to pass on. Default `None`: all |
| `timeout` | As in the client's methods. Default: the client's |
| `websocket` | A `WebSocketConfig` for both sides of a [WebSocket](#websockets). Default: the application's for the client's side, the client's for the upstream's |

The query is always passed on as it came. If the request's path ends with
`path`, that part is sent as the client encoded it, so `%2F` stays `%2F`. A path
with a `.` or `..` segment is answered with a 400, also if it is encoded or
separated by backslashes: the upstream could leave the path of `url` with it.
One leading `/` in `path` is ignored.

## Headers

Everything is passed on in both directions, repeated `Set-Cookie` headers and
compressed bodies included, except:

- Headers about one connection only: `Connection` and what it names,
  `Keep-Alive`, `TE`, `Trailer`, `Transfer-Encoding`, `Upgrade`, and `Alt-Svc` from
  the upstream. Trailers are not passed on.
- `Host` is that of `url`. HTTP/1.1 upstreams can be sent another one with
  `set_headers={"Host": ...}`.
- `X-Forwarded-For`, `X-Forwarded-Host` and `X-Forwarded-Proto` tell the upstream
  about the client. If the peer is one of your
  [`trusted_proxies`](behind-a-reverse-proxy), its values are kept and its address is appended to
  `X-Forwarded-For`. From anybody else these headers, any other `X-Forwarded-*` and
  `X-Real-IP` are dropped. `Forwarded` is always dropped.

An upstream that trusts a header such as `X-Remote-User` must get it only from
you. A header in `set_headers` or `remove_headers` replaces or removes every
spelling the client may send: case doesn't matter, and `X_Remote_User`, which
some servers read as the same name, is dropped, too. If you don't always set
such a header, list it in `remove_headers`. Also make sure that the upstream
can't be reached around your server.

The upstream gets the browser's cookies and `Authorization` header, including
those of your own application. In the other direction, the upstream's `Set-Cookie`
headers set cookies for your address: an upstream you don't trust can replace your
own cookies, the login included. [`credentials`](proxy-credentials) keeps them apart.

Headers and cookies you set on the `ProxyResponse` are added to the upstream's.
A header replaces the upstream's header of that name. The upstream is asked
when the response is sent, after your middlewares ran: they see neither its
status nor its headers. Use an [`on_response_prepare` hook](response-hooks) for that.

`Location` headers and links in the body are not rewritten. Tell the upstream
which path it is served under, for example with `X-Forwarded-Prefix` in
`set_headers` if it supports that.

(proxy-credentials)=
## Keeping logins apart

By default the upstream is trusted with everything the browser sends, your
application's login included. For one that isn't, say with `credentials` what it may
see and set. The code is the same in `async def` and `def` handlers:

```python
from wirehawk.web import ProxyCredentials, ProxyResponse

ADDON = ProxyCredentials(
    request_cookies={"addon_session"},
    response_cookies={"addon_session"},
)

ProxyResponse(client, url, credentials=ADDON, set_headers={"X-Remote-User": "ada"})
```

| | |
| --- | --- |
| `authorization` | Pass the browser's `Authorization` header to the upstream, and the upstream's `WWW-Authenticate` and `Authentication-Info` headers back. Default: `False` |
| `request_cookies` | Names of the browser's cookies to send to the upstream. Default: none |
| `response_cookies` | Names of the cookies the upstream may set in the browser. Default: none |

So `ProxyCredentials()` passes no login and no cookie on. It applies to WebSocket
handshakes as well, whether the upstream accepts or refuses them.

- Cookie names are compared exactly, case included. An upstream doesn't work if it needs a cookie
  that isn't listed, so look up which ones it uses. Don't list a name that your application uses, too.
- `Clear-Site-Data` of the upstream is dropped, whatever it names: it would apply to your application, too.
- A cookie in `response_cookies` may have any `Path`, `Domain` and lifetime. Browsers keep a limited
  number of cookies per site, so an upstream that sets a listed name for very many paths can push
  your application's cookies out. List none for an upstream you don't trust that far.
- `set_headers` and `remove_headers` come on top. With `set_headers={"Authorization": ...}` your
  server logs in to the upstream itself. Cookies and headers you set on the `ProxyResponse` are
  sent to the browser as always.
- Only `Authorization` and cookies are looked at. If your application also accepts logins in
  [another header](alternative-credentials), such as `X-Api-Key` or `Sec-WebSocket-Protocol`, list
  that in `remove_headers`. A token in the query is passed on with the query.

```{warning}
This keeps cookies apart, not pages. A page of the upstream comes from the same origin
as your application, whatever its path. Its scripts can send requests to your application
with the user's login, read the answers, and use cookies that aren't `HttpOnly`.
Serve upstreams whose pages you don't trust under a host name of their own.
```

## Timeouts

The client's `Timeout` applies. `read` is how long the upstream may be silent,
before its answer and in the middle of it. Server-sent events and long polls can
be silent for longer:

```python
from wirehawk.client import Timeout

ProxyResponse(client, url, timeout=Timeout(read=None))
```

A client that is slow to read the answer doesn't count as silence of the
upstream, and until the upstream answers, neither does one that is slow to send
its body. Once the upstream has answered, `read` bounds each stretch in which it
sends nothing and the client sends no more of its body either. So if both sides
of a stream may pause for longer than `read`, set `Timeout(read=None)` there as
well. If the upstream has answered but doesn't take the rest of the body, the
longer one of `read` and `write` applies. The server's
[`body_read`, `body_total` and `write` timeouts](timeouts) bound the client's side.

## Failures

| What happened | The client gets |
| --- | --- |
| The upstream can't be reached, breaks the protocol, or `address_filter` refuses it | 502 |
| A client timeout ran out before the upstream's answer | 504 |
| A WebSocket, and the client that sends to the upstream has as many open as its [`Limits(max_websockets=)`](client-websocket-limit) allows | 503 |
| The request body is over `max_body_size` | 413 |
| The client stopped sending its body | 408 |
| A `CONNECT` request that opens no WebSocket | 501 |
| The client that sends to the upstream closes before the upstream's answer | 502 |
| That client was already closed | 500 |
| The upstream's body breaks off, or times out | The connection or stream is aborted, so that part of a body never looks complete |

Failures of the upstream are logged as warnings on `wirehawk.web`, without path
and query.

If the client goes away, the request to the upstream is cancelled at once, also
while the upstream is silent. HTTP/1.1 can't tell a client that is gone from one
that only closed its sending side. Both count as gone.

A pooled connection may be closed by the upstream just when a request is sent
on it. Requests that are safe to repeat are then sent again. Others get a 502,
because the upstream may have processed them.

A `ProxyResponse` answers one request.

## Bodies

A body is sent on as it arrives, with its `Content-Length` if it has one. Your
handler can also read it first, with `request.read()`. It is then sent as a
whole, always with a `Content-Length`: some small web servers understand nothing
else. After a partial read there is nothing complete to send, which is an error
(500).

## WebSockets

The examples above pass WebSockets on, too: route `*` covers their handshakes over
HTTP/1.1, HTTP/2 and HTTP/3. The upstream is asked first, over HTTP/1.1, with the same
path, query and headers as for any other request. It also chooses the subprotocol,
from those the client offers. `set_headers` and `remove_headers` can change that offer
(`Sec-WebSocket-Protocol`), but no other `Sec-WebSocket-*` header.
If it accepts, the client is accepted with the upstream's headers, such as
`Set-Cookie`. If it refuses, the client gets its status, headers and body. A body
of 16 KiB or more can be missing. A 2xx status without an upgrade, an interim response
(1xx) before the answer, or no valid answer, is a 502, and an upstream that takes longer than `Timeout(read=)` a 504.

Then the messages go in both directions on the native I/O threads. If one side is
slow, the other is slowed down. The two connections stay separate:

- Each has its own pings, limits and compression. A ping of the
  client is answered by your server, not by the upstream. A connection on which
  no pong comes back is dropped, and the other one with it.
- A message is passed on once all of it is there. One over `max_message_size` (4 MiB
  by default) ends the WebSocket. Raise it for upstreams that send more:

```python
from wirehawk.web import WebSocketConfig

ProxyResponse(client, url, websocket=WebSocketConfig(max_message_size=64 * 1024 * 1024))
```

- Compression costs time twice, once on each side. For an upstream on the same machine or
  network, turn it off in the client: `ClientConfig(websocket=WebSocketConfig(compression=False))`.

When one side closes, the other one is closed with the same code and reason. When one
is lost, the other one is dropped without a close frame, which its peer
sees as code 1006. Your handler ends when both have ended. A side that closes is sent
the answer to its close frame first; if it doesn't read, that takes up to
`close_timeout` (5 seconds; 0: no wait). If you close the client, both sides are closed with 1001.
A side that still has messages to take gets those first, which takes up to its `close_timeout` too.

`allowed_origins` and `require_origin` are checked before the upstream is asked: those of
`websocket=`, or the application's where it has none (`{"*"}` allows every origin). If the login
behind your upstream is a cookie, [set them](websocket-origins), or let the
upstream check `Origin`, which is passed on.

`on_response_prepare` hooks see the status 101 and can change the headers, but
not the status: refuse a WebSocket in your handler or in a middleware.

In a `def` handler a WebSocket keeps one thread for as long as it is open. Prefer
`async def` with an `AsyncClient`.

## Tests

[`wirehawk_mock`](testing.md) answers these requests, too, so tests need no upstream.
WebSockets always go to the network: run a [test server](testing.md) as their upstream.
