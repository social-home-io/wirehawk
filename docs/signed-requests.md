# Signed requests

Services that call you, such as webhooks, sign what they send with a secret that
you share with them. `SignedRequests` checks that signature. A route with
`signed=webhook` answers 403 to everything else, before the handler runs.

::::{tab-set}

:::{tab-item} Async
:sync: async

```python
import os

from wirehawk.web import Application, AsyncRequest, AuthPolicy, Response, SignedRequests

webhook = SignedRequests(
    os.environb[b"HOOK_KEY"],
    signature_header="X-Signature",
    timestamp_header="X-Timestamp",
)
app = Application()


@app.post("/hook", signed=webhook, auth_policy=AuthPolicy.PUBLIC, max_body_size=256 * 1024)
async def hook(request: AsyncRequest) -> Response:
    event = await request.json()
    ...
    return Response(status=204)
```

:::

:::{tab-item} Sync
:sync: sync

```python
import os

from wirehawk.web import Application, AuthPolicy, Response, SignedRequests, SyncRequest

webhook = SignedRequests(
    os.environb[b"HOOK_KEY"],
    signature_header="X-Signature",
    timestamp_header="X-Timestamp",
)
app = Application()


@app.post("/hook", signed=webhook, auth_policy=AuthPolicy.PUBLIC, max_body_size=256 * 1024)
def hook(request: SyncRequest) -> Response:
    event = request.json()
    ...
    return Response(status=204)
```

:::
::::

The signature is an HMAC-SHA256 of the timestamp, a dot and the raw body. Other
routes check nothing.

## The options

| | |
| --- | --- |
| `keys` | The secret, as `bytes`, at least 16 of them. Several during a [change of the key](signed-requests-keys) |
| `signature_header` | The header that holds the signature |
| `timestamp_header` | The header that says when the request was signed, in seconds since the epoch. `None` if the service sends none: then a recorded request stays valid, see [repeats](signed-requests-repeats) |
| `tolerance` | How many seconds the timestamp may be older or newer than the clock. Default: 300 |
| `prefix` | What the header has before the signature, such as `"sha256="`. Default: nothing |
| `encoding` | `SignatureEncoding.HEX` (default) or `SignatureEncoding.BASE64` |
| `message` | A function that puts together the signed bytes, for a [format of its own](signed-requests-formats) |
| `claim` | A function that refuses [repeats](signed-requests-repeats) |
| `clock` | Returns the seconds since the epoch. Default: `time.time` |

(signed-requests-formats)=
## Formats of other services

There are no presets: the documentation of the service says which headers it sends and
what it signs. If that is only the body:

```python
webhook = SignedRequests(key, signature_header="X-Hub-Signature-256", timestamp_header=None, prefix="sha256=")
```

For another order or more fields, write a `message` function. It gets the request, the
timestamp and the body, and returns the bytes that were signed:

```python
def message(request: Request, timestamp: str, body: bytes) -> bytes:
    return f"v0:{timestamp}:".encode() + body


webhook = SignedRequests(
    key,
    signature_header="X-Slack-Signature",
    timestamp_header="X-Slack-Request-Timestamp",
    prefix="v0=",
    message=message,
)
```

- **Include the timestamp** in the result if there is a `timestamp_header`. Otherwise anybody can
  put a new one on a recorded request. The same goes for every other header that your handler relies on.
- It is a plain `def` in both kinds of handlers and must not block. It runs before the signature is
  checked, so don't trust what it reads. If a header is missing or malformed, let the `KeyError` or
  `ValueError` pass: any `LookupError` or `ValueError` is a 403. Other errors are a 500, or the
  answer of the `HTTPException` that you raise. If the log says `message raised KeyError` for requests of the
  service itself, look for a mistake in the function.
- The signature and the timestamp each need a header of their own, and the signature one value.
  Check formats that put several into one header in your handler.

## What is checked, and when

1. The headers: exactly one signature and one timestamp, both well formed, and the age. A
   request that fails here is refused before its body is received.
2. The [login and permissions](authentication.md), if the application has an `AuthConfig` and the
   route isn't public. Most services can't log in: give the route `auth_policy=AuthPolicy.PUBLIC`. That
   skips the login, not the signature.
3. The body, up to [`max_body_size`](request-body-limits). A larger one is a 413. No thread waits while it arrives, except in
   `ExecutionMode.THREADED` with middlewares.
4. The signature, in constant time, and the age again.
5. `claim`, if there is one.

The handler then reads the body with `read()`, `json()`, `post()`, `iter_chunks()` or `multipart()`, but
not through `request.content`, which is at its end.

- Anybody can make up headers that pass the first step, so the server receives and keeps their body
  until the signature turns out wrong. Set a small `max_body_size` on the route.
  It also bounds the time for the signature, about half a millisecond per MiB, which an `async def` handler's
  event loop spends.
- The body is always complete before the handler starts, as with
  [`BodyDelivery.COMPLETE`](body-delivery).
- Path, query and method aren't signed unless `message` adds them. Use one key per service, and
  one per route if a service calls several that must not be mixed up.
- Every route decorator, `add_route()` and `add_view()` take the option, for every method except `CONNECT`.
  WebSocket handshakes are refused.
- Middlewares run before the check. One that stores or passes on the body does so unchecked.
  If a middleware or `verify` reads the body, it has to use `request.read()` or what builds on it, such as `json()`:
  after `request.content`, `iter_chunks()` or `save_body()`, the signature can't be checked, which is a 500.
- If [requests from other sites](cross-site-requests) are refused, that doesn't concern a service, only browsers.

(signed-requests-repeats)=
## Repeats

Within `tolerance`, somebody who recorded a request can send it again. If handling one twice does
harm, keep a list of what came in already, in a store that all your workers share. `claim` gets
an ID of what was signed, once the signature is known to be valid. It returns `True` if it
is new, and `False` otherwise:

::::{tab-set}

:::{tab-item} Async
:sync: async

```python
async def claim(delivery: str) -> bool:
    # In one step, so that two requests at once can't both be the first.
    return bool(await redis.set(f"hook:{delivery}", 1, nx=True, ex=900))


webhook = SignedRequests(key, signature_header="X-Signature", timestamp_header="X-Timestamp", claim=claim)
```

:::

:::{tab-item} Sync
:sync: sync

```python
def claim(delivery: str) -> bool:
    # In one step, so that two requests at once can't both be the first.
    return bool(redis.set(f"hook:{delivery}", 1, nx=True, ex=900))


webhook = SignedRequests(key, signature_header="X-Signature", timestamp_header="X-Timestamp", claim=claim)
```

:::
::::

- Keep an ID for more than twice the `tolerance`, as a timestamp may also be in the future. Without a
  `timestamp_header`, keep it for as long as the key is in use.
- The ID is the SHA-256 of the signed bytes. It isn't one of the service's own delivery IDs: those
  are often not signed, so anybody could change them.
- A repeat gets a 409. To answer otherwise, raise an `HTTPException` in `claim`.
- An ID is claimed before the handler runs. If the handler then fails and the service sends exactly the
  same again, that is a repeat as well. Services that sign each attempt anew, with a new timestamp,
  aren't affected. For others, store the event first and work on it later, or leave out `claim` and
  recognise the service's delivery ID in your handler.
- If `claim` raises anything else, or returns something other than a `bool`, the answer is a 500 and the
  handler doesn't run.
- It can be `async def` or `def`, whatever the handler is. In the default mode, a `def` runs in a worker thread, so it may
  block. `ExecutionMode.THREADED` takes only a `def`.

(signed-requests-keys)=
## Keys

- Take the key as the service shows it: most use its text as it stands
  (`key.encode()`), others say that it is hex or base64 and has to be decoded.
- To change it, accept both for a while, `SignedRequests([new, old], ...)`, and then remove the old one.
- Signatures are computed with HMAC-SHA256 from Python's standard library.

## In a handler

`webhook.is_valid(request, body)` tells whether the signature fits that `body`, for handlers that
decide themselves, for example because the key depends on the path. It never blocks and doesn't call `claim`.

## Logs and events

The response never tells why a request was refused. The `wirehawk.web` logger does at DEBUG level, with
the method and the route, but nothing else that the client sent: `Refused signed request for POST /hook: wrong signature`.
Each refusal is a [security event](security-events.md) as well.
