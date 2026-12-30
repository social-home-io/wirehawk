# Security events

An application can be told about each security decision that wirehawk makes for it:
who was let in, who was refused, and who got banned. Pass a function, and store
or send the events as you like:

::::{tab-set}

:::{tab-item} Async
:sync: async

```python
import logging

from wirehawk.web import Application, AsyncBanMiddleware, BanList, SecurityEvent, SecurityEventOutcome

audit = logging.getLogger("audit")


def on_security_event(event: SecurityEvent) -> None:
    if event.outcome is not SecurityEventOutcome.ALLOWED:
        audit.warning(
            "%s %s (%s): %s %s from %s",
            event.kind,
            event.outcome,
            event.reason,
            event.method,
            event.route,
            event.client,
        )


app = Application(middlewares=[AsyncBanMiddleware(BanList())], on_security_event=on_security_event)
```

:::

:::{tab-item} Sync
:sync: sync

```python
import logging

from wirehawk.web import (
    Application,
    BanList,
    ExecutionConfig,
    ExecutionMode,
    SecurityEvent,
    SecurityEventOutcome,
    ServerConfig,
    SyncBanMiddleware,
)

audit = logging.getLogger("audit")


def on_security_event(event: SecurityEvent) -> None:
    if event.outcome is not SecurityEventOutcome.ALLOWED:
        audit.warning(
            "%s %s (%s): %s %s from %s",
            event.kind,
            event.outcome,
            event.reason,
            event.method,
            event.route,
            event.client,
        )


app = Application(
    config=ServerConfig(execution=ExecutionConfig(mode=ExecutionMode.THREADED)),
    middlewares=[SyncBanMiddleware(BanList())],
    on_security_event=on_security_event,
)
```

:::
::::

Requests and connections that the server refuses by itself, such as malformed ones, are
no security events. An option of its own [reports them in groups](early-refusals).

Without the option, nothing is reported. The events and the rules below are the
same for `async def` and `def` handlers.

## What an event holds

| `SecurityEvent` | |
| --- | --- |
| `kind` | A `SecurityEventKind`: `AUTHENTICATION`, `AUTHORIZATION`, `THROTTLING`, `BAN`, `NETWORK`, `SIGNED_LINK`, `CROSS_SITE`, `SIGNED_REQUEST`, `DECOY` or `HOST` |
| `outcome` | A `SecurityEventOutcome`: `ALLOWED`; `DENIED`; `ERROR`: the check gave no verdict, and the request was refused; `IMPOSED`: a ban began; `REPORTED`: a policy in [`report_only`](report-only) would have refused the request, which went on |
| `reason` | A `SecurityEventReason`, see below |
| `method` | The request method. `"_OTHER"` stands for one that is neither a standard method nor the one the route is registered for. |
| `route` | The pattern of the route as you registered it, such as `"/join/{token}"`, or `"/files/{tail}"` for a static directory. For `DECOY`, the decoy as you named it. `None` if no route matched. |
| `client` | [`request.client_network`](behind-a-reverse-proxy): an `IPv4Network` or `IPv6Network`. For `MANY_BANS`, the larger network |

`kind`, `outcome` and `reason` are members of string enums (`enum.StrEnum`), which
`wirehawk.web` exports. Compare them with `is`, or use `match`, so that a type checker
finds a misspelled name and a choice you forgot. Each member is also its lowercase
string: `SecurityEventOutcome.DENIED` is `"denied"` in a log line, as a metric label and
in JSON, and `SecurityEventOutcome("denied")` gives the member back. `method` and `route`
stay plain strings, since the application and the client choose them.

An event leaves out what else the client sent: the path and its parameters, the
query, header fields, cookies, the body, and the account of a login. The
principal and the text of errors are missing as well. If you need more, such as
the name of a user, log it in `verify` or in the handler, where you know what is
safe to keep.

:::{note}
The address of a client is personal data in many places. Decide how long you
keep it, or leave it out. An event has no time: the function is called at
the moment of the decision, an `async def` a little later.
:::

## Reasons

| `kind` | `outcome` | `reason` | |
| --- | --- | --- | --- |
| `AUTHENTICATION` | `ALLOWED` | `VERIFIED` | [`AuthConfig.verify`](authentication.md) returned a principal |
| | `ALLOWED` | `ANONYMOUS` | A route with [`AuthPolicy.OPTIONAL`](optional-login) goes on without a principal: the credentials were absent or rejected |
| | `DENIED` | `UNAUTHENTICATED` | `identify` or `verify` returned `None` or raised `HTTPUnauthorized` |
| | `DENIED` | `REFUSED` | It raised another HTTP exception below 500, such as a redirect to a login page |
| | `ERROR` | `CHECK_FAILED` | It raised anything else, or returned something wrong |
| | `ALLOWED` | `LOGIN_SUCCEEDED` | [`attempt.succeeded()`](login-protection) was called |
| | `DENIED` | `LOGIN_FAILED` | `attempt.failed()` was called |
| `AUTHORIZATION` | `ALLOWED` | `PERMITTED` | `AuthConfig.authorize` returned `True` |
| | `DENIED` | `FORBIDDEN` | It returned `False` or raised `HTTPForbidden` |
| | `DENIED` | `REFUSED` | It raised another HTTP exception below 500 |
| | `ERROR` | `CHECK_FAILED` | It raised anything else, or returned something wrong |
| `THROTTLING` | `DENIED` | `NETWORK_LIMIT` | `LoginProtection` had no attempt left for the client network |
| | `DENIED` | `ACCOUNT_LIMIT` | It had one for the network, but none for the account |
| | `DENIED` | `REQUEST_LIMIT` | The client has as many running requests as [`max_requests_per_client`](requests-per-client) allows |
| | `DENIED` | `RATE_LIMIT` | The request is above a [`rate_limit`](route-rate-limits) of its route |
| `BAN` | `DENIED` | `BANNED` | The application's [ban policy](ban-scope), a ban middleware or a login attempt refused the client |
| | `IMPOSED` | `TOO_MANY_FAILURES` | `attempt.failed()` or a decoy got the client banned. Follows its `LOGIN_FAILED` or `PROBED`. |
| | `IMPOSED` | `MANY_BANS` | That ban was one of many in a larger network, which is now [banned whole](wider-bans). Follows its `TOO_MANY_FAILURES`; `client` is the larger network. |
| `NETWORK` | `DENIED` | `OUTSIDE_NETWORKS` | The client is in none of the [`networks`](route-networks) of the route or the application |
| `SIGNED_LINK` | `DENIED` | `INVALID_LINK` | A route with [`signed=links`](signed-routes) or a call of `links.check(request)` refused the request: it has no link, or one that is changed or expired |
| `CROSS_SITE` | `DENIED` | `FOREIGN_ORIGIN` | The application's [`cross_site`](cross-site-requests) config refused a request that comes from another site |
| `SIGNED_REQUEST` | `DENIED` | `INVALID_SIGNATURE` | A route with [`SignedRequests`](signed-requests.md) refused the request: its signature is missing or wrong, or it is too old |
| | `DENIED` | `REPEATED` | Its `claim` returned `False`: the same request came before |
| | `DENIED` | `REFUSED` | `claim` or `message` raised an HTTP exception below 500 |
| | `ERROR` | `CHECK_FAILED` | `claim` raised anything else, `message` raised something other than a `LookupError` or `ValueError`, or one of them returned something wrong |
| `DECOY` | `DENIED` | `PROBED` | A client asked for one of the application's [decoys](decoys), and nothing says that a browser did. It counts towards a ban, unless the client is in the list's `exempt` or a trusted proxy stands for an unknown client |
| | `DENIED` | `FROM_BROWSER` | The same, but a web page may have made a browser send it: it doesn't count towards a ban |
| `HOST` | `REPORTED` | `UNKNOWN_HOST` | The host is not in [`allowed_hosts`](allowed-hosts), which is in `report_only`. If the policy is enforced, it is an [early refusal](early-refusals) and no event. |

With [`report_only`](report-only), `FOREIGN_ORIGIN`, `REQUEST_LIMIT` and `RATE_LIMIT` come with the outcome `REPORTED` instead of `DENIED`.

- One request can cause several events: `VERIFIED` comes before `PERMITTED` or
  `FORBIDDEN`. With `LoginProtection` inside `verify`, both report what they
  decided, so count `LOGIN_FAILED` or `UNAUTHENTICATED`, not all denials.
- With [`AuthConfig.identify`](limiting-guesses), a wrong credential produces
  `LOGIN_FAILED` before `UNAUTHENTICATED`. A successful login produces
  `LOGIN_SUCCEEDED` before `VERIFIED`. Missing credentials produce only
  `UNAUTHENTICATED`. A limit or ban that blocks an attempt inside the guard
  also produces `REFUSED`. An application-wide ban stops the request before
  the guard and produces only `BANNED`.
- On an optional route, a wrong credential produces `LOGIN_FAILED` before `ANONYMOUS`.
  What the handler answers after that, such as a 401 of its own, is no event. With
  [several credential sources](alternative-credentials) a request still produces one
  login event, and no event names the source.
- `CHECK_FAILED` includes a client that disconnects while `verify` reads the body.
- `RATE_LIMIT` comes after `VERIFIED` and before `PERMITTED`, or alone if the limit is one by client, which goes before the login.
- `OUTSIDE_NETWORKS` is the only event of its request: the 403 comes before
  the middlewares and authentication. `route` is `None` if no route matched. A client that
  passes the network check isn't reported for that.
- `INVALID_LINK` is the only event of its request, too, apart from those with `REPORTED`. The event doesn't say what was wrong with
  the link; the `wirehawk.web` logger does at debug level. A valid link isn't reported, and
  neither is `links.is_valid(request)`, which refuses nothing.
- A valid signed request isn't reported, and neither is `webhook.is_valid(request, body)`. If the route
  also needs a login, `VERIFIED` can come before `INVALID_SIGNATURE`.
- `FOREIGN_ORIGIN` with `DENIED` is the only event of its request as well, and `route` is `None` if no route matched.
  The event doesn't name the other site. `client` is the visitor whose browser was made to send
  the request, not an attacker: don't ban it for that.
- `FROM_BROWSER` doesn't make `client` an attacker either: anyone can put a link to a decoy, or an
  image with its address, on a page.
- What decides nothing is not reported: public routes without a refusal by `networks`, `cross_site`, a signed link or a signed request, a 404 that is no decoy, a 405, CORS
  preflights, a refused WebSocket `Origin`, a login attempt that ends without an outcome, a cancelled async check.
  A blocking verifier can finish on its worker thread and report a decision even
  after the request is cancelled.
- `RateLimiter` and `BanList` know no request. If you call `hit()`, `strike()`,
  `ban()` or `unban()` yourself, nothing is reported: their results tell you what
  happened. The same goes for an `HTTPUnauthorized` or `HTTPForbidden` that a
  handler or your own middleware raises.

## Rules for the function

A plain `def` is called right after the decision took effect and before the response is sent, on the thread
that decided: the event loop, or a worker thread. So it must not block, and it must be
thread-safe. An `async def` can wait for a database or a webhook, and
[no request waits for it](async-security-events).

Either way it holds none of wirehawk's locks and may use your `BanList` or `RateLimiter`.
If it raises an `Exception`, the decision stands and the response is the same.
That event is lost, and the error is logged on `wirehawk.web`, at most once a minute with a
count of the others. It can't refuse a request: do that in `verify`, `authorize` or a
middleware. As elsewhere, `SystemExit` and `KeyboardInterrupt` are not caught. In an `async def` they
end the event loop, as in any `asyncio` task: don't call `sys.exit()` in it.

With several [worker processes](server.md), each one calls the function for its own requests.

(async-security-events)=
### An async function

An `async def` works in both execution modes. It runs on the server's event loop, or on that of the
lifecycle hooks in `THREADED` mode, so it can use what an `on_startup` hook opened:

```python
import asyncio

from wirehawk.client import AsyncClient
from wirehawk.web import Application, SecurityEvent, SecurityEventKind


async def start(app: Application) -> None:
    app.state["client"] = AsyncClient()


async def stop(app: Application) -> None:
    await app.state["client"].close()


async def on_security_event(event: SecurityEvent) -> None:
    if event.kind is SecurityEventKind.BAN:
        async with asyncio.timeout(5):
            await app.state["client"].post(
                "https://alerts.example/hook", json={"reason": event.reason, "client": str(event.client)}
            )


app = Application(on_security_event=on_security_event)
app.on_startup.append(start)
app.on_cleanup.append(stop)
```

- There is one call at a time, in the order of the decisions of each request. A slow call delays the events
  behind it, so give everything it waits for a timeout.
- Up to 10,000 events wait. More are dropped, which is logged as a warning at most once a
  minute with a count. If a call takes 100 ms, a flood of more than ten events a second fills the
  queue sooner or later. Return early for events you don't need, or put the
  others into a list and write them together.
- The server's stop waits for the events that are left, before the `on_cleanup` hooks and for at most
  another `ServerTimeouts.shutdown_grace`. Then it cancels the call and logs how many events are lost. With
  [worker processes](server.md), `WorkersConfig.kill_after` has to leave time for that.
- It can't call `server.stop()` itself, which would wait for it; `server.request_stop()` works.
- If an application has several servers, each one has its own queue.
- It doesn't see the [context variables](https://docs.python.org/3/library/contextvars.html) of the request.
- For a [mocked request](testing.md), which has no server, it runs in a task on the running event loop. Without one, it
  runs before the decision returns. There it sees the context variables of its caller, and calls for several requests can overlap.

In an application of `def` handlers, a plain `def` can hand slow work to a thread of yours instead. Decide what
happens when its queue is full:

```python
import queue
import threading

from wirehawk.web import Application, SecurityEvent

events: queue.Queue[SecurityEvent] = queue.Queue(maxsize=10_000)


def write_events() -> None:
    while True:
        store(events.get())  # yours


def start(app: Application) -> None:
    threading.Thread(target=write_events, daemon=True).start()


def on_security_event(event: SecurityEvent) -> None:
    try:
        events.put_nowait(event)
    except queue.Full:
        pass  # dropped


app = Application(on_security_event=on_security_event)
app.on_startup.append(start)
```

This loses the events that still wait when the server stops; drain the queue in `on_cleanup` if you need them.

(early-refusals)=
## Refusals before a handler

The server refuses much before any code of yours runs: malformed requests, unknown hosts,
connections past a limit. To hear of it, pass a `RefusalConfig`. The function
gets what was refused since its last call, counted for each reason and client, so a flood
of bad requests is no flood of calls:

::::{tab-set}

:::{tab-item} Async
:sync: async

```python
import logging

from wirehawk.web import Application, RefusalConfig, Refusals

audit = logging.getLogger("audit")


async def on_refusals(refusals: tuple[Refusals, ...]) -> None:
    for refused in refusals:
        audit.warning("refused %d times (%s): %s", refused.count, refused.reason, refused.client)


app = Application(refusals=RefusalConfig(on_refusals=on_refusals))
```

:::

:::{tab-item} Sync
:sync: sync

```python
import logging

from wirehawk.web import (
    Application,
    ExecutionConfig,
    ExecutionMode,
    RefusalConfig,
    Refusals,
    ServerConfig,
)

audit = logging.getLogger("audit")


def on_refusals(refusals: tuple[Refusals, ...]) -> None:
    for refused in refusals:
        audit.warning("refused %d times (%s): %s", refused.count, refused.reason, refused.client)


app = Application(
    config=ServerConfig(execution=ExecutionConfig(mode=ExecutionMode.THREADED)),
    refusals=RefusalConfig(on_refusals=on_refusals),
)
```

:::
::::

| `RefusalConfig` | |
| --- | --- |
| `on_refusals` | The function: `async def`, or a plain `def` that must not block |
| `interval` | Seconds between two calls, 10 by default. If nothing was refused, there is no call. While an `async def` call still runs, the next one waits and its counts add up. |
| `max_clients` | How many entries of one call name a client, 1000 by default and at most 10,000. The rest is counted without the client, so a flood from many addresses takes no more memory. |

| `reason`, a `RefusalReason` | |
| --- | --- |
| `MALFORMED` | Not valid HTTP, or a part of it that the server doesn't implement |
| `HEAD_TOO_LARGE` | `max_request_line`, `max_header_size` or `max_headers` of `ServerLimits`, or `HTTP2Config.max_header_list_size` |
| `SLOW_HEAD` | The request head took longer than `ServerTimeouts.request_header` |
| `UNKNOWN_HOST` | The host is not in [`allowed_hosts`](allowed-hosts) |
| `TOO_MANY_RESETS` | The client cancelled more requests in a second than `HTTP2Config.max_rst_per_second` allows, which also holds for HTTP/3. The connection was closed. |
| `CLIENT_CONNECTIONS` | The client had [`max_connections_per_client`](connections-per-client) connections already |
| `CONNECTIONS` | The server had `ServerLimits.max_connections` connections already, whoever opened them |
| `AMBIGUOUS_PATH` | [`strict_paths`](strict-paths) refused the path |
| `FORWARDING_HEADERS` | [`strict_forwarded`](strict-forwarded) refused the forwarding headers |
| `WEBSOCKET_ORIGIN` | [`allowed_origins` or `require_origin`](websockets.md) refused the handshake |
| `PLAIN_HTTP` | [`plain_http`](plain-http) of the route or application needs HTTPS, and the request was no `GET` or `HEAD` to redirect |
| `WEBSOCKETS` | The server had [`ServerLimits.max_websockets`](server-websocket-limit) WebSockets already, whoever opened them |

`client` is the `IPv4Network` or `IPv6Network` that `request.client_network` would be. It is
`None` if the server can't tell who it was:

- The peer is one of your `trusted_proxies`. The server refuses most of these requests before it
  believes any header, so they count for the proxy. `AMBIGUOUS_PATH`, `WEBSOCKET_ORIGIN`, `PLAIN_HTTP` and `WEBSOCKETS`
  name the client behind it.
- The connection came through a Unix domain socket.
- A QUIC connection was refused before the client had proved its address.
- There were more than `max_clients` entries.

:::{warning}
Don't ban a client for every reason:

- `UNKNOWN_HOST` and `WEBSOCKET_ORIGIN`: it can be a visitor whose browser another site made send the request.
- `CONNECTIONS` and `WEBSOCKETS`: it is anyone who came while the server was full.
- `FORWARDING_HEADERS`: it can be a visitor whose company's web proxy adds such a header.
- `SLOW_HEAD`: it can be on a bad connection.
- `CLIENT_CONNECTIONS`: it can be many users behind one address.
- `MALFORMED`: a few can come from a broken client.

An address can stand for many users in any case: an office, a mobile network, or a proxy that is
missing in `trusted_proxies`. A ban shuts out all of them.
:::

The function runs on the server's event loop, or on the loop of the lifecycle hooks in
`THREADED` mode. The last call comes when the server stops, before the `on_cleanup` hooks
(not if its event loop was closed without `stop()`). An
`Exception` it raises is logged like one of `on_security_event`, and that report is lost.
As elsewhere, `SystemExit` and `KeyboardInterrupt` are not caught.

Give everything that an `async def` function waits for a timeout, such as a request to a webhook.
Until a call returns, there are no further reports, which is logged as a warning at most once a
minute, and the server can't finish its stop. The function can't call `server.stop()` itself, which
would wait for it; `server.request_stop()` works. If an application has
several servers, each one reports its own refusals.

Failed TLS and QUIC handshakes, idle connections that time out and bodies past a limit are not
counted, nor is one that turns out malformed after its request head was accepted. Your handler decides about bodies. Each [worker process](server.md) reports its own
refusals.
