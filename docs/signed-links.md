# Signed links

`SignedLinks` makes links that open one resource for a limited time, for example
a download in a mail. Whoever has the link can use it, without a login. It
allows `GET` and `HEAD` only. A route with `signed=links` needs a valid one; other
routes check nothing.

::::{tab-set}

:::{tab-item} Async
:sync: async

```python
import os
from urllib.parse import quote

from wirehawk.web import Application, AsyncRequest, FileResponse, Response, SignedLinks

links = SignedLinks(bytes.fromhex(os.environ["LINK_KEY"]))
app = Application()


@app.post("/share/{name}")  # protect this one: it hands out access
async def share(request: AsyncRequest) -> Response:
    target = "/files/" + quote(request.match_info["name"], safe="")
    return Response(text=request.public_origin + links.sign(target, 24 * 3600))


@app.get("/files/{name}", signed=links)
async def file(request: AsyncRequest) -> FileResponse:
    return FileResponse(find_file(request.match_info["name"]))  # yours
```

:::

:::{tab-item} Sync
:sync: sync

```python
import os
from urllib.parse import quote

from wirehawk.web import Application, FileResponse, Response, SignedLinks, SyncRequest

links = SignedLinks(bytes.fromhex(os.environ["LINK_KEY"]))
app = Application()


@app.post("/share/{name}")  # protect this one: it hands out access
def share(request: SyncRequest) -> Response:
    target = "/files/" + quote(request.match_info["name"], safe="")
    return Response(text=request.public_origin + links.sign(target, 24 * 3600))


@app.get("/files/{name}", signed=links)
def file(request: SyncRequest) -> FileResponse:
    return FileResponse(find_file(request.match_info["name"]))  # yours
```

:::
::::

(signed-routes)=
## Routes that need a link

With `signed=links` the server checks the link before the handler runs. Without a
valid link the answer is 403, whether it is missing, changed or expired.

- Every route decorator, `add_route()`, `add_view()` and `add_static()` take the option.
  Each route can have its own `SignedLinks`, with a key of its own.
- It is for `GET` and `HEAD`. Another method is a `ValueError` when you register the
  route, and so is a view that also implements another method, or a function for every
  method (`*`). Register other methods as routes [beside it](views.md).
  `app.websocket()` doesn't take the option.
- A `HEAD` request needs a link too, as the `GET` route answers it. If you register
  a `HEAD` route of its own, give it the option as well.
- The option adds to the [login and permissions](authentication.md) of a route and
  replaces none of them, see [below](signed-links-login).
- With [`networks`](route-networks) of the route or the
  [application](application-networks), a link only works from these networks. A client
  outside them gets the 403 before its link is checked.
- Like the login, it guards what the route's handler answers. Middlewares run before
  the check, so one that caches responses must not hand them to others.

## In a handler

To decide in your own code, for example because a link is only one way in, use the methods:

| | |
| --- | --- |
| `sign(target, expires_in, *, subject=None)` | Returns `target` with `link_expires` and `link_signature` added to its query. The link expires in `expires_in` seconds. With a [`subject`](signed-link-subject), `link_subject` is added as well. |
| `check(request)` | Raises `HTTPForbidden` unless the request has a valid link. The response doesn't tell why. |
| `is_valid(request)` | The same as a `bool` |
| `subject(request)` | The [subject](signed-link-subject) of a valid link, `None` if there is no valid link or it has none |

The class works the same in `async def` and `def` handlers, in both execution
modes. Its methods never block, apart from a [`check_subject`](signed-link-subject) of yours, and all handlers can share an instance.

## The key

The key is a secret of at least 32 bytes. Create it once, keep it with your other
secrets, and give the same one to all worker processes:

```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

- Whoever has the key can make links. Use a key for this purpose only, and another
  one for each application: a link names no host, so it is valid wherever the
  path and the key are the same.
- A link can't be revoked, unless it [belongs to a session](signed-link-subject) or something else
  that you can end. A new key ends all links of the old one. To let these
  run out instead, sign with the new key and accept either:
  `new.is_valid(request) or old.is_valid(request)`.

Links are signed with HMAC-SHA256 from Python's standard library.

(signed-link-subject)=
## Links that end with a session

By default a link works until it expires, also after the user who asked for it has logged
out. To end it earlier, sign it with a `subject`, such as the id of the session, and tell
with `check_subject` whether that is still valid:

::::{tab-set}

:::{tab-item} Async
:sync: async

```python
from wirehawk.web import ActiveRequests, AsyncRequest, SignedLinks

active = ActiveRequests()


async def session_is_valid(request: AsyncRequest, session_id: str) -> bool:
    active.add(request, session_id)  # optional: the logout also ends downloads under way
    return await session_exists(session_id)  # yours


links = SignedLinks(key, check_subject=session_is_valid)
link = links.sign("/files/report.pdf", 3600, subject=session.id)
```

:::

:::{tab-item} Sync
:sync: sync

```python
from wirehawk.web import ActiveRequests, SignedLinks, SyncRequest

active = ActiveRequests()


def session_is_valid(request: SyncRequest, session_id: str) -> bool:
    active.add(request, session_id)  # optional: the logout also ends downloads under way
    return session_exists(session_id)  # yours


links = SignedLinks(key, check_subject=session_is_valid)
link = links.sign("/files/report.pdf", 3600, subject=session.id)
```

:::
::::

`signed=links` on a route then calls `check_subject` for every link
that has a subject, once its signature and expiry are right. `False` refuses the link as an
expired one. [`ActiveRequests`](ending-sessions) ends what a link has running already.

- **The subject is no secret.** Whoever has the link can read it, and changing it makes the
  link invalid. Use an id that logs nobody in, never the value of a session cookie or a token.
- It can be any text that isn't empty: a session, a user, a share that its owner can withdraw.
- Without `check_subject`, a link with a subject is always refused, so forgetting the check lets nobody
  in. A link without a subject is valid as before: `check_subject` isn't called. If a route
  must have links with one only, compare `links.subject(request)` with `None` in the handler.
- It must return a `bool`. Anything else, and an exception, is a 500.
- Write `check_subject` [like your handlers](callback-forms), and don't mix the two forms. An `async def` is awaited on
  the event loop. A plain `def` before an `async def` handler or a static file may run there as well, so it must not
  wait. Before a `def` handler it may run on several worker threads at once, so what it uses has to be
  thread-safe. `ExecutionMode.THREADED` needs a plain `def`: the server doesn't start otherwise.
- `check()` and `is_valid()` call a plain `def` as well. They can't await an `async def`, and raise a `TypeError`.
- To decide in a handler or in `verify`, use `subject()`. It doesn't call
  `check_subject`, so the decision is yours:

::::{tab-set}

:::{tab-item} Async
:sync: async

```python
@app.get("/files/{name}")
async def file(request: AsyncRequest) -> FileResponse:
    session_id = links.subject(request)
    if session_id is None or not await session_exists(session_id):  # yours
        raise HTTPForbidden()
    return FileResponse(find_file(request.match_info["name"]))
```

:::

:::{tab-item} Sync
:sync: sync

```python
@app.get("/files/{name}")
def file(request: SyncRequest) -> FileResponse:
    session_id = links.subject(request)
    if session_id is None or not session_exists(session_id):  # yours
        raise HTTPForbidden()
    return FileResponse(find_file(request.match_info["name"]))
```

:::
::::

An `HTTPForbidden` of your own isn't reported as a [security event](security-events.md). One from `check()` is.

## What a link allows

A link is valid for the exact path and query that were signed. An added, removed or
reordered parameter, or another spelling of the same path, makes it invalid.
That includes parameters that mail and analytics services add to links.

- `target` is a path with an optional query, not a whole URL. Add the
  [public origin](public-origin) in front of the result.
- `target` can't have parameters named `link_subject`, `link_expires` or `link_signature` of its own, also when percent-encoded.
- Encode what you insert, with `quote(name, safe="")` in the path and `urlencode()` in the
  query. `sign()` raises a `ValueError` for a target that a browser would change, such as
  one with spaces, non-ASCII characters, a fragment or `..`.
- Sign the path that the server receives, if a reverse proxy changes it.
- Methods other than `GET` and `HEAD` are refused, and so are WebSocket handshakes.
  Your handler must not change anything on a `GET`.

## Expiry

The time is checked when the request arrives, against the clock of the server
(`clock=`, by default `time.time`). `expires_in` has no default. The expiry is
rounded up to a full second, and from that second on the link is refused.

- A download that has begun continues after the expiry. Resuming it with a `Range` request
  needs a valid link.
- If several servers share a key, keep their clocks in sync.
- Caches don't know the expiry. Send `Cache-Control: no-store`, or a `max-age`
  that you can accept after it.

(signed-links-logging)=
## Logging

A link is a credential until it expires, so Wirehawk keeps it out of its logs:

- A refused link is one DEBUG line on `wirehawk.web`, with the route and the reason:
  `Refused signed link for GET /files/{name}: expired`. The other reasons are a wrong
  signature, a malformed link, the method, a WebSocket handshake and the [subject](signed-link-subject),
  which isn't logged itself. A request without a
  `link_signature` logs nothing.
- The built-in [access log](logging.md) leaves out the query. Do the same in a
  `formatter` of your own, and in the logs of a reverse proxy.
- Pages opened by a link pass it on in the `Referer` header of requests to the same site,
  and depending on the browser to others. The
  optional [security headers](security-headers) turn that off with `Referrer-Policy: no-referrer`.

(signed-links-login)=
## Together with a login

With an [`AuthConfig`](authentication.md), a route with `signed=links` needs both:

| Route | Needs |
| --- | --- |
| `signed=links, auth_policy=AuthPolicy.PUBLIC` | A link. The policy skips the login only. |
| `signed=links` | A link and a login |
| `signed=links, permissions=[...]` | A link and a login with these permissions |

The link is checked before the login, so a request without one gets a 403 and `verify` isn't called.
The refusal is a [security event](security-events.md).

To accept a link *or* a login, leave `signed` out and ask in `verify`:

::::{tab-set}

:::{tab-item} Async
:sync: async

```python
async def verify(request: AsyncRequest) -> User | None:
    if links.is_valid(request):
        return LINK_VISITOR  # a User of yours without permissions
    return await find_user(request)
```

:::

:::{tab-item} Sync
:sync: sync

```python
def verify(request: SyncRequest) -> User | None:
    if links.is_valid(request):
        return LINK_VISITOR  # a User of yours without permissions
    return find_user(request)
```

:::
::::

An invalid link then counts as none, so the answer is a 401. `verify` runs for every
route that is not public, so a link works wherever you sign one: only sign targets
that the person who asks for the link may open.
