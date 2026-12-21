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

```python
from wirehawk.web import Application, Request, Response, SyncRequest, json_response

app = Application()


@app.get("/hello/{name}")
async def hello(request: Request) -> Response:
    return Response(text=f"hello {request.match_info['name']}")


@app.post("/items")
def create(request: SyncRequest) -> Response:  # blocking handlers work too
    return json_response(request.json(), status=201)
```

### async tests

```python
async def test_hello(wirehawk_client):
    client = await wirehawk_client(app)  # starts a TestServer, returns a TestClient
    r = await client.get("/hello/hawk")
    assert r.status_code == 200
    assert r.text == "hello hawk"

    r = await client.post("/items", json={"name": "x"})
    assert r.status_code == 201 and r.json() == {"name": "x"}
```

`TestClient` is a `wirehawk.client.AsyncClient` whose `base_url` is the test
server, so everything the client can do works: `client.stream(...)`,
`await client.websocket("/ws")`, cookies, auth, `raise_for_status()`.

```python
async def test_with_server(wirehawk_server):
    server = await wirehawk_server(app)  # TestServer
    async with AsyncClient() as c:
        r = await c.get(server.url("/hello/x"))  # http://127.0.0.1:<port>/hello/x
```

### sync tests

```python
def test_hello_sync(wirehawk_sync_client):
    client = wirehawk_sync_client(app)  # server runs on a background thread
    assert client.get("/hello/hawk").text == "hello hawk"
```

### Options

```python
from wirehawk.web import ExecutionMode

await wirehawk_client(app, server_kwargs={"mode": ExecutionMode.THREADED})
await wirehawk_client(app, server_kwargs={"tls": server_tls_config}, verify="ca.pem")
await wirehawk_client(app, server_kwargs={"config": my_server_config}, http2=True)
```

`TestServer(app, *, config=None, tls=None, http3=False, mode=None, host="127.0.0.1", port=0)`:
`config` defaults to `app.config` with its `listen` addresses replaced by the
test listener. Client keyword arguments are `AsyncClient` / `SyncClient` options
(`trust_env` defaults to `False`).

### Without fixtures

```python
from wirehawk.testing import SyncTestClient, TestClient, TestServer

async with TestClient(TestServer(app)) as client:
    r = await client.get("/hello/x")

with SyncTestClient(app) as client:
    r = client.get("/hello/x")

async with TestServer(app) as server:  # or: with TestServer(app) as server:  (background thread)
    print(server.url("/"), server.port)
```

| fixture | returns |
| --- | --- |
| `wirehawk_server` | `await wirehawk_server(app, **TestServer_kwargs)` → `TestServer` |
| `wirehawk_client` | `await wirehawk_client(app_or_server, server_kwargs=None, **client_kwargs)` → `TestClient` |
| `wirehawk_sync_client` | `wirehawk_sync_client(app_or_server, server_kwargs=None, **client_kwargs)` → `SyncTestClient` |
| `wirehawk_unused_port` | `wirehawk_unused_port()` → a free TCP port |
| `wirehawk_mock` | an active `MockRouter` |

Everything created through a fixture is closed at teardown. A `TestClient`
stops the server it started on `await client.close()` and on leaving
`async with` (it extends `AsyncClient`, whose `close()` is awaited; see the
{ref}`client migration note <client-migration>` for the old spelling).
A `SyncTestClient` does the same on `client.close()` and on leaving `with`.

For type checkers, annotate the fixtures with the factory protocols
(`ServerOptions` and `wirehawk.client.ClientOptions` type the keyword arguments):

```python
from wirehawk.testing import WirehawkClientFactory


async def test_typed(wirehawk_client: WirehawkClientFactory) -> None:
    client = await wirehawk_client(app, http2=True)  # TestClient
```

## Requests without a server

Test middlewares, views, rate limiters and peer-address logic without a server
or connection, as with aiohttp's `make_mocked_request`.
`make_mocked_request(method, path, headers, match_info=..., app=...,
remote=..., body=...)` builds a real `Request` (`make_mocked_sync_request`
a `SyncRequest`, same arguments).

```python
from wirehawk.testing import make_mocked_request


async def test_middleware():
    request = make_mocked_request("GET", "/api/x", {"X-Forwarded-For": "203.0.113.7"}, remote="10.0.0.1")
    assert (await my_middleware(request, handler)).status == 200
```

You can also pass an application, route parameters and a request body.

```python
from wirehawk.testing import make_mocked_request, make_mocked_sync_request


async def test_rate_limit() -> None:
    request = make_mocked_request(
        "POST",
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
    assert view(make_mocked_sync_request("GET", "/x", body=b"")).status == 200
```

Headers are passed as given (`Host` sets `request.host`, default `localhost`;
`request.content_length` comes from a `Content-Length` header only).
Both helpers support `request.content` and `request.multipart()` and use
the application's body limit. You can change it with
`request.set_max_body_size()` before the first read.
A response can be prepared and written (the output is discarded): an
`AsyncStreamResponse` with a mocked `Request`, a `SyncStreamResponse` with a
mocked `SyncRequest`;
`request.abort()` sets `request.aborted` (later response writes raise
`ConnectionClosedError`, as on a served request), and `request.websocket()` raises
`RuntimeError` (test WebSockets through a client). Arguments no server would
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
  `match_content=b"..."`, `match=lambda request: ...`.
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
a `TestServer` and `wirehawk_mock` work together; requests from
`TestClient` / `SyncTestClient` are never intercepted. Configure with the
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
