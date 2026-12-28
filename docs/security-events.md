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

Without the option, nothing is reported. The events and the rules below are the
same for `async def` and `def` handlers.

## What an event holds

| `SecurityEvent` | |
| --- | --- |
| `kind` | A `SecurityEventKind`: `AUTHENTICATION`, `AUTHORIZATION`, `THROTTLING`, `BAN`, `NETWORK`, `SIGNED_LINK` or `CROSS_SITE` |
| `outcome` | A `SecurityEventOutcome`: `ALLOWED`; `DENIED`; `ERROR`: the check gave no verdict, and the request was refused; `IMPOSED`: a ban began |
| `reason` | A `SecurityEventReason`, see below |
| `method` | The request method. `"_OTHER"` stands for one that is neither a standard method nor the one the route is registered for. |
| `route` | The pattern of the route as you registered it, such as `"/join/{token}"`, or `"/files/{tail}"` for a static directory. `None` if no route matched. |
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
the moment of the decision.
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
| `BAN` | `DENIED` | `BANNED` | The application's [ban policy](ban-scope), a ban middleware or a login attempt refused the client |
| | `IMPOSED` | `TOO_MANY_FAILURES` | `attempt.failed()` got the client banned. Follows its `LOGIN_FAILED`. |
| | `IMPOSED` | `MANY_BANS` | That ban was one of many in a larger network, which is now [banned whole](wider-bans). Follows its `TOO_MANY_FAILURES`; `client` is the larger network. |
| `NETWORK` | `DENIED` | `OUTSIDE_NETWORKS` | The client is in none of the [`networks`](route-networks) of the route or the application |
| `SIGNED_LINK` | `DENIED` | `INVALID_LINK` | A route with [`signed=links`](signed-routes) or a call of `links.check(request)` refused the request: it has no link, or one that is changed or expired |
| `CROSS_SITE` | `DENIED` | `FOREIGN_ORIGIN` | The application's [`cross_site`](cross-site-requests) config refused a request that comes from another site |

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
- `OUTSIDE_NETWORKS` is the only event of its request: the 403 comes before
  the middlewares and authentication. `route` is `None` if no route matched. A client that
  passes the network check isn't reported for that.
- `INVALID_LINK` is the only event of its request, too. The event doesn't say what was wrong with
  the link; the `wirehawk.web` logger does at debug level. A valid link isn't reported, and
  neither is `links.is_valid(request)`, which refuses nothing.
- `FOREIGN_ORIGIN` is the only event of its request as well, and `route` is `None` if no route matched.
  The event doesn't name the other site. `client` is the visitor whose browser was made to send
  the request, not an attacker: don't ban it for that.
- What decides nothing is not reported: public routes without a refusal by `networks`, `cross_site` or a signed link, a 404 or 405, CORS
  preflights, a login attempt that ends without an outcome, a cancelled async check.
  A blocking verifier can finish on its worker thread and report a decision even
  after the request is cancelled.
- `RateLimiter` and `BanList` know no request. If you call `hit()`, `strike()`,
  `ban()` or `unban()` yourself, nothing is reported: their results tell you what
  happened. The same goes for an `HTTPUnauthorized` or `HTTPForbidden` that a
  handler or your own middleware raises.

## Rules for the function

It is called right after the decision took effect and before the response is sent, on the thread that decided: the
event loop, or a worker thread. So it must not block, and it must be thread-safe. It holds
none of wirehawk's locks and may use your `BanList` or `RateLimiter`.

If it raises an `Exception`, the decision stands and the response is the same.
That event is lost, and the error is logged on `wirehawk.web`, at most once a minute with a
count of the others. It can't refuse a request: do that in `verify`, `authorize` or a
middleware. As elsewhere, `SystemExit` and `KeyboardInterrupt` are not caught.

It is a plain `def`, also in an `asyncio` application, since `LoginProtection` decides
where nothing can be awaited. An `async def` is refused with a `TypeError`. Wirehawk
has no queue and starts no task for events. For slow work, such as a database or a
webhook, hand them over to your own, and decide what happens when it is full:

::::{tab-set}

:::{tab-item} Async
:sync: async

```python
import asyncio

from wirehawk.web import Application, SecurityEvent

events: asyncio.Queue[SecurityEvent] = asyncio.Queue(maxsize=10_000)


def enqueue(event: SecurityEvent) -> None:
    if not events.full():  # else it is dropped
        events.put_nowait(event)


async def write_events() -> None:
    while True:
        await store(await events.get())  # yours


async def start(app: Application) -> None:
    loop = asyncio.get_running_loop()
    app.state["events"] = loop, asyncio.create_task(write_events())


async def stop(app: Application) -> None:
    app.state["events"][1].cancel()


def on_security_event(event: SecurityEvent) -> None:
    loop, _ = app.state["events"]
    loop.call_soon_threadsafe(enqueue, event)  # plain handlers and checks run on other threads


app = Application(on_security_event=on_security_event)
app.on_startup.append(start)
app.on_cleanup.append(stop)
```

:::

:::{tab-item} Sync
:sync: sync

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

:::
::::

Both lose the events that are still waiting when the server stops; drain the queue
in `on_cleanup` if you need them. With several [worker processes](server.md), each one calls the function for its own requests.
