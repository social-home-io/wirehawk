# Signed links

`SignedLinks` makes links that open one resource for a limited time, for example
a download in a mail. Whoever has the link can use it, without a login. It
allows `GET` and `HEAD` only. Nothing is signed or checked until you use it.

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


@app.get("/files/{name}")
async def file(request: AsyncRequest) -> FileResponse:
    links.check(request)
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


@app.get("/files/{name}")
def file(request: SyncRequest) -> FileResponse:
    links.check(request)
    return FileResponse(find_file(request.match_info["name"]))  # yours
```

:::
::::

| | |
| --- | --- |
| `sign(target, expires_in)` | Returns `target` with `link_expires` and `link_signature` added to its query. The link expires in `expires_in` seconds. |
| `check(request)` | Raises `HTTPForbidden` unless the request has a valid link. The response doesn't tell why. |
| `is_valid(request)` | The same as a `bool` |

The class works the same in `async def` and `def` handlers, in both execution
modes. Its methods never block, and all handlers can share an instance.

## The key

The key is a secret of at least 32 bytes. Create it once, keep it with your other
secrets, and give the same one to all worker processes:

```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

- Whoever has the key can make links. Use a key for this purpose only, and another
  one for each application: a link names no host, so it is valid wherever the
  path and the key are the same.
- A link can't be revoked. A new key ends all links of the old one. To let these
  run out instead, sign with the new key and accept either:
  `new.is_valid(request) or old.is_valid(request)`.

Links are signed with HMAC-SHA256 from Python's standard library.

## What a link allows

A link is valid for the exact path and query that were signed. An added, removed or
reordered parameter, or another spelling of the same path, makes it invalid.
That includes parameters that mail and analytics services add to links.

- `target` is a path with an optional query, not a whole URL. Add the
  [public origin](public-origin) in front of the result.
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
  signature, a malformed link, the method and a WebSocket handshake. A request without a
  `link_signature` logs nothing.
- The built-in [access log](logging.md) leaves out the query. Do the same in a
  `formatter` of your own, and in the logs of a reverse proxy.
- Pages opened by a link pass it on in the `Referer` header of requests to the same site,
  and depending on the browser to others. The
  optional [security headers](security-headers) turn that off with `Referrer-Policy: no-referrer`.

## Together with a login

With an [`AuthConfig`](authentication.md), make the route `public=True` and call
`check()` as above. To accept a link or a login on the same route, ask in `verify`:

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
