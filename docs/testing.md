# Testing with pytest-wirehawk

pytest plugin for [wirehawk](https://github.com/social-home-io/wirehawk):

* **test your server**: run a `wirehawk.web.Application` on a free local port
  and talk to it with a client bound to it (like `pytest-aiohttp`);
* **mock your client**: answer requests made with `wirehawk.client` from
  canned responses, without network (like `respx` / `pytest-httpx` / `aioresponses`).

```bash
pip install pytest-wirehawk
# or, with the project extra:
pip install "wirehawk[server,testing]"
```

The fixtures are registered automatically. The async fixtures run on
[pytest-asyncio](https://pytest-asyncio.readthedocs.io/): mark async tests
with `@pytest.mark.asyncio` or set `asyncio_mode = auto` in your pytest config.
Server testing needs `wirehawk-server` (`pip install "wirehawk[server]"`);
client mocking only needs the client.

## Testing a server

Pass the fixture client directly to code that accepts a client. The inherited
`SyncTestClient.default()` and `AsyncTestClient.default()` methods return the
ordinary process-wide clients, which have no connection to your test server.
Wirehawk owns these defaults. Closing one or entering it as a context
manager raises `RuntimeError`.

```python
from wirehawk.web import Application, AsyncRequest, Response, SyncRequest, json_response

app = Application()


@app.get("/hello/{name}")
async def hello(request: AsyncRequest) -> Response:
    return Response(text=f"hello {request.match_info['name']}")


@app.post("/items")
def create(request: SyncRequest) -> Response:  # blocking handlers work too
    return json_response(request.json(), status=201)
```

Every server helper comes in an async and a sync form with the same method
names; the async form is awaited, the sync form blocks. Both forms serve both
execution modes (`AUTO` and `THREADED`).

| | Async (`async def` tests) | Sync (plain `def` tests) | Common base (annotations) |
| --- | --- | --- | --- |
| Test server | `AsyncTestServer` | `SyncTestServer` | `TestServer` |
| Test client | `AsyncTestClient` (an `AsyncClient`) | `SyncTestClient` (a `SyncClient`) | `TestClient` |
| Server fixture | `wirehawk_async_server` | `wirehawk_sync_server` | |
| Client fixture | `wirehawk_async_client` | `wirehawk_sync_client` | |
| Fixture type | `WirehawkAsyncServerFactory`, `WirehawkAsyncClientFactory` | `WirehawkSyncServerFactory`, `WirehawkSyncClientFactory` | |
| Mocked request | `make_mocked_async_request()` → `AsyncRequest` | `make_mocked_sync_request()` → `SyncRequest` | `Request` |

### Clients

::::{tab-set}

:::{tab-item} Async
:sync: async

```python
async def test_hello(wirehawk_async_client):
    client = await wirehawk_async_client(app)  # starts an AsyncTestServer, returns an AsyncTestClient
    r = await client.get("/hello/hawk")
    assert r.status_code == 200
    assert r.text == "hello hawk"

    r = await client.post("/items", json={"name": "x"})
    assert r.status_code == 201 and r.json() == {"name": "x"}
```

:::

:::{tab-item} Sync
:sync: sync

```python
def test_hello(wirehawk_sync_client):
    client = wirehawk_sync_client(app)  # starts a SyncTestServer (background threads), returns a SyncTestClient
    r = client.get("/hello/hawk")
    assert r.status_code == 200
    assert r.text == "hello hawk"

    r = client.post("/items", json={"name": "x"})
    assert r.status_code == 201 and r.json() == {"name": "x"}
```

:::
::::

`AsyncTestClient` is a `wirehawk.client.AsyncClient` and `SyncTestClient` a
`wirehawk.client.SyncClient` whose `base_url` is the test server, so
everything the client can do works: `client.stream(...)`,
`client.websocket("/ws")`, cookies, auth, `raise_for_status()`.

### Raw request targets

The client resolves dot segments, so `client.get("/static/%2e%2e/app.py")`
requests `/app.py`. To test how a server treats such a path, replace the
path of a parsed `URL`: it is then sent as it is. It works the same with
`AsyncTestClient` (`await` the call):

```python
from dataclasses import replace

from wirehawk import URL


def test_path_traversal(wirehawk_sync_client):
    client = wirehawk_sync_client(app)
    base = URL.parse(client.url("/"))
    r = client.get(replace(base, path="/static/%2e%2e/app.py"))
    assert r.status_code == 404
```

The path must start with `/`, and whitespace and control characters are
still refused.

### Servers

The server fixtures start a test server and return it; use any client with
`server.url(path)`.

::::{tab-set}

:::{tab-item} Async
:sync: async

```python
from wirehawk.client import AsyncClient


async def test_with_server(wirehawk_async_server, wirehawk_async_client):
    server = await wirehawk_async_server(app)  # AsyncTestServer
    async with AsyncClient() as c:
        r = await c.get(server.url("/hello/x"))  # http://127.0.0.1:<port>/hello/x
    client = await wirehawk_async_client(server)  # a test client of this server
```

:::

:::{tab-item} Sync
:sync: sync

```python
from wirehawk.client import SyncClient


def test_with_server(wirehawk_sync_server, wirehawk_sync_client):
    server = wirehawk_sync_server(app)  # SyncTestServer
    with SyncClient() as c:
        r = c.get(server.url("/hello/x"))  # http://127.0.0.1:<port>/hello/x
    client = wirehawk_sync_client(server)  # a test client of this server
```

:::
::::

A client fixture takes an application or a test server of its own form:
`wirehawk_async_client` refuses a `SyncTestServer` and `wirehawk_sync_client`
an `AsyncTestServer` with a `TypeError` that names the other fixture.

### Options

```python
from wirehawk.web import ExecutionMode

await wirehawk_async_server(app, mode=ExecutionMode.THREADED)
await wirehawk_async_client(app, server_kwargs={"mode": ExecutionMode.THREADED})
await wirehawk_async_client(app, server_kwargs={"tls": server_tls_config}, verify="ca.pem")
wirehawk_sync_server(app, config=my_server_config)
wirehawk_sync_client(app, server_kwargs={"config": my_server_config}, http2=True)
```

`AsyncTestServer(app, *, config=None, tls=None, http3=False, mode=None, host="127.0.0.1", port=0)`
(`SyncTestServer` takes the same arguments): `config` defaults to
`app.config` with its `listen` addresses replaced by the test listener, and
`mode` overrides its execution mode. Client keyword arguments are
`AsyncClient` / `SyncClient` options (`trust_env` defaults to `False`).

Where the server runs:

- `AsyncTestServer` runs an `AsyncServer`: in `AUTO` mode on the test's event
  loop, in `THREADED` mode on native worker threads (its lifecycle hooks on
  the server's own hook loop thread).
- `SyncTestServer` runs a `SyncServer`: in `AUTO` mode on its own event loop
  thread, in `THREADED` mode on native worker threads. Its `start()` cancels
  startup hooks that are still running after 30 seconds and raises
  `TimeoutError`, so a hung hook fails the test instead of hanging it.
  `start()` calls from several threads start the server once; the others
  raise `RuntimeError`.

### Without fixtures

::::{tab-set}

:::{tab-item} Async
:sync: async

```python
from wirehawk.testing import AsyncTestClient, AsyncTestServer

async with AsyncTestClient(AsyncTestServer(app)) as client:  # or AsyncTestClient(app)
    r = await client.get("/hello/x")

async with AsyncTestServer(app) as server:  # await server.start() / await server.close()
    print(server.url("/"), server.port)
```

:::

:::{tab-item} Sync
:sync: sync

```python
from wirehawk.testing import SyncTestClient, SyncTestServer

with SyncTestClient(SyncTestServer(app)) as client:  # or SyncTestClient(app)
    r = client.get("/hello/x")

with SyncTestServer(app) as server:  # server.start() / server.close()
    print(server.url("/"), server.port)
```

:::
::::

A test client starts its server unless it runs already, and stops it again
on `close()` (awaited on `AsyncTestClient`) and on leaving `with` /
`async with` if it started it. A client takes a server of its own form:
`AsyncTestClient(SyncTestServer(app))` and `SyncTestClient(AsyncTestServer(app))`
raise `TypeError`. `TestServer` and `TestClient` are the common bases for
annotations (`server.url()`, `server.port`, `client.server`, `client.app`);
they cannot be instantiated.

| fixture | returns |
| --- | --- |
| `wirehawk_async_server` | `await wirehawk_async_server(app, **server_options)` → `AsyncTestServer` |
| `wirehawk_sync_server` | `wirehawk_sync_server(app, **server_options)` → `SyncTestServer` |
| `wirehawk_async_client` | `await wirehawk_async_client(app_or_async_test_server, server_kwargs=None, **client_options)` → `AsyncTestClient` |
| `wirehawk_sync_client` | `wirehawk_sync_client(app_or_sync_test_server, server_kwargs=None, **client_options)` → `SyncTestClient` |
| `wirehawk_unused_port` | `wirehawk_unused_port()` → a free TCP port |
| `wirehawk_mock` | an active `MockRouter` |

Everything created through a fixture is closed at teardown.

For type checkers, annotate the fixtures with the factory protocols
(`ServerOptions` and `wirehawk.client.ClientOptions` type the keyword arguments):

```python
from wirehawk.testing import WirehawkAsyncClientFactory, WirehawkSyncServerFactory


async def test_typed(wirehawk_async_client: WirehawkAsyncClientFactory) -> None:
    client = await wirehawk_async_client(app, http2=True)  # AsyncTestClient


def test_typed_sync(wirehawk_sync_server: WirehawkSyncServerFactory) -> None:
    server = wirehawk_sync_server(app)  # SyncTestServer
```

## Requests without a server

Test middlewares, views, rate limiters and peer-address logic without a server
or connection, as with aiohttp's `make_mocked_request`.
`make_mocked_async_request(method, path, headers, match_info=..., app=...,
remote=..., body=...)` builds a real `AsyncRequest` (`make_mocked_sync_request`
a `SyncRequest`, same arguments).

::::{tab-set}

:::{tab-item} Async
:sync: async

```python
from wirehawk import HTTPMethod
from wirehawk.testing import make_mocked_async_request


async def test_middleware():
    request = make_mocked_async_request(HTTPMethod.GET, "/api/x", {"X-Forwarded-For": "203.0.113.7"}, remote="10.0.0.1")
    assert (await my_middleware(request, handler)).status == 200
```

:::

:::{tab-item} Sync
:sync: sync

```python
from wirehawk import HTTPMethod
from wirehawk.testing import make_mocked_sync_request


def test_middleware():
    request = make_mocked_sync_request(HTTPMethod.GET, "/api/x", {"X-Forwarded-For": "203.0.113.7"}, remote="10.0.0.1")
    assert my_sync_middleware(request, handler).status == 200
```

:::
::::

For a middleware that uses `request.client_ip`, also pass
`app=Application(config=ServerConfig(trusted_proxies=["10.0.0.0/8"]))`. For
`request.public_origin`, set `public_origin` or `forwarded_origin` there, too.
A mocked request is not checked for `allowed_hosts`, `plain_http`, `max_requests_per_client`, `max_websockets`, `strict_forwarded` or
`strict_paths`: that needs a test server.

For code that looks at [`request.listener`](unix-listeners), pass
`listener=Listener(kind=ListenerKind.UNIX, path="/run/myapp/control.sock")`: the
request then has that very object as its listener and `::` as its address.
Without it, the listener is the one for TCP and QUIC. Both functions take it.
For an [adopted listener](adopted-listeners), pass
`listener=Listener(kind=ListenerKind.ADOPTED, name="cloud")` and the address that
`adopt_connection()` or `adopt_stream()` would be told as `remote=`.
`request.local_address` is `127.0.0.1` with port 80, or 443 for `scheme="https"`, and `None` with these two listeners.

For code that asks whether its client left, pass `disconnected=True`:
[`request.disconnected`](client-disconnects) is then `True` from the start. A
mocked request has no connection, so nothing else changes it, and nothing
cancels the code under test; cancel its task yourself to test that path.
`request.wait_disconnected()` returns at once: `True` with `disconnected=True`, else `False`.
`request.respond()` takes one response, which is then discarded.

You can also pass an application, route parameters and a request body.

```python
from wirehawk import HTTPMethod
from wirehawk.testing import make_mocked_async_request, make_mocked_sync_request


async def test_rate_limit() -> None:
    request = make_mocked_async_request(
        HTTPMethod.POST,
        "/api/items?page=2",  # the target as sent: path and query
        {"X-Forwarded-For": "203.0.113.7", "Content-Type": "application/json"},  # or (name, value) pairs
        match_info={"id": "42"},
        app=app,  # request.app and its state / JSON codec (default: a new Application)
        remote="10.0.0.1",  # or ("10.0.0.1", 4444) / Address; default 127.0.0.1
        body=b'{"a": 1}',  # read() / text() / json() / post() / iter_chunks()
        http_version="HTTP/1.1",  # "HTTP/1.0", "HTTP/2", "HTTP/3"
        scheme="http",  # or "https" (request.secure)
    )
    assert (await rate_limit_middleware(request, handler)).status == 429


def test_sync_view() -> None:
    assert view(make_mocked_sync_request(HTTPMethod.GET, "/x", body=b"")).status == 200
```

Headers are passed as given (`Host` sets `request.host`, default `localhost`;
`request.content_length` comes from a `Content-Length` header only).
Both helpers support `request.content` and `request.multipart()` and use
the application's body limit. You can change it with
`request.set_max_body_size()` before the first read.
A response can be prepared and written (the output is discarded, but a status or header
that a server refuses raises the same `ValueError`): an
`AsyncStreamResponse` with a mocked `AsyncRequest`, a `SyncStreamResponse` with a
mocked `SyncRequest`;
`request.abort()` sets `request.aborted` (later response writes raise
`ConnectionClosedError`, as on a served request), and `request.websocket()` raises
`RuntimeError` (test WebSockets through a test client). Arguments no server would
deliver (spaces or control characters in the target, CR/LF in a header value,
an unknown HTTP version) raise `ValueError`.

## Mocking the client

The `wirehawk_mock` fixture intercepts requests from **every**
`wirehawk.client.SyncClient` / `AsyncClient` (and `wirehawk.get(...)`) while the
test runs. Responses are real client responses of the client's form
(`SyncResponse` from `SyncClient`, `AsyncResponse` from `AsyncClient`), and
redirects, auth, cookies, retries and `raise_for_status()` run through the
normal client code.

```python
import re

import pytest
import wirehawk
from wirehawk import ConnectTimeout
from wirehawk.client import AsyncClient, HTTPStatusError
from wirehawk.testing import MockResponse


def test_users(wirehawk_mock):
    wirehawk_mock.get("https://api.test/users", json=[{"id": 1}])
    assert wirehawk.get("https://api.test/users").json() == [{"id": 1}]


async def test_async(wirehawk_mock):
    route = wirehawk_mock.post("https://api.test/items", status=201, json={"id": 7}, match_json={"name": "x"})
    async with AsyncClient() as client:
        r = await client.post("https://api.test/items", json={"name": "x"})
    assert r.status_code == 201
    assert route.called and route.call_count == 1
    assert route.calls[0].request.headers["content-type"] == "application/json"


def test_errors(wirehawk_mock):
    wirehawk_mock.get("https://api.test/down", exc=ConnectTimeout("timed out"))
    wirehawk_mock.get(re.compile(r"https://api\.test/missing/\d+"), status=404)
    with pytest.raises(ConnectTimeout):
        wirehawk.get("https://api.test/down")
    with pytest.raises(HTTPStatusError):
        wirehawk.get("https://api.test/missing/3").raise_for_status()


def test_sequence_and_callback(wirehawk_mock):
    wirehawk_mock.get("https://api.test/job", responses=[MockResponse(202), MockResponse(200, json={"done": True})])
    wirehawk_mock.post("https://api.test/echo", callback=lambda req: MockResponse(200, content=req.content))
    assert wirehawk.get("https://api.test/job").status_code == 202
    assert wirehawk.get("https://api.test/job").json() == {"done": True}
    assert wirehawk.post("https://api.test/echo", content=b"hi").content == b"hi"
```

### Routes

`wirehawk_mock.add(method, url, **options)`, or `.get/.post/.put/.patch/.delete/.head/.options(url, **options)`,
returns a `MockRoute` (`route.called`, `route.call_count`, `route.calls`).

* **URL**: an exact URL string (a query in it must match exactly, in any
  order; without a query any query matches), a compiled regex (`re.match`
  on the full URL), or `None` for any URL. `method=None` / `"*"` matches any method.
* **Extra matchers**: `match_params={...}` (exact query), `match_headers={...}`
  (these headers present with these values), `match_json=...`,
  `match_content=b"..."`, `match=lambda request: ...`
  (always a plain function).
* **Response**: `status=`, `headers=`, and one of `content=`, `text=`,
  `json=`, `chunks=[b"..", b".."]` (for `client.stream(...)`),
  `http_version="HTTP/1.1" | "HTTP/2" | "HTTP/3"`; or `callback=fn(request) -> MockResponse`
  (sync or `async def`; blocking clients need a sync callback); or
  `exc=SomeError(...)`; or `responses=[...]`, a sequence of any of these.
* **Repetition**: a route answers any number of requests; a `responses`
  sequence answers `len(responses)` requests; `times=n` sets the limit
  (with a sequence, the last entry repeats). Routes are tried in
  registration order; exhausted routes are skipped.

`wirehawk_mock.calls` lists every request (`Call(request, response, exception, route)`).
A request that matches no route raises `UnmatchedRequestError` (an
`AssertionError`) listing the registered routes.

### Passthrough

Unmatched requests to `localhost` / loopback addresses go to the network, so
a test server and `wirehawk_mock` work together; requests from
`AsyncTestClient` / `SyncTestClient` are never intercepted. Configure with the
marker or the router:

```python
@pytest.mark.wirehawk_mock(passthrough=["https://real.example/"], passthrough_loopback=False)
def test_x(wirehawk_mock):
    wirehawk_mock.add_passthrough(re.compile(r"https://.*\.internal/"))
```

A string passthrough entry names an origin and an optional path prefix:
`"https://real.example/v1"` lets through `https://real.example/v1/...` but
not `/v10`, another port or `https://real.example.other.test/`. A regular
expression is matched against the full URL.

### Unused routes and unmatched requests

At teardown, `wirehawk_mock` fails the test if a route was never called, or
if a request matched no route, even when the code under test caught the
`UnmatchedRequestError` (both skipped when the test failed already). Opt out
per test, class or module:

```python
@pytest.mark.wirehawk_mock(assert_all_called=False, assert_all_matched=False)
def test_optional_calls(wirehawk_mock): ...
```

### Without pytest

```python
from wirehawk.testing import MockRouter

with MockRouter() as mock:  # runs verify() on a clean exit: all called, all matched
    mock.get("https://api.test/", text="ok")
    ...
```

### Limitations

* WebSocket connections are not mocked (they go to the network).
* Mocked responses have no TLS information (`response.tls is None`) and the
  body is served as given (no `Content-Encoding` decoding).
