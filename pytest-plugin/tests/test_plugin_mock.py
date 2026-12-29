"""MockRouter: matching, responses, client integration (direct use, no pytester)."""

from __future__ import annotations

import asyncio
import contextlib
import re
import threading

import pytest
import wirehawk
from wirehawk import ConnectError, ConnectTimeout, ReadTimeout
from wirehawk.client import (
    AsyncClient,
    AsyncResponse,
    Auth,
    BasicAuth,
    DigestAuth,
    HTTPStatusError,
    Request,
    RetryConfig,
    SyncClient,
    SyncResponse,
    TooManyRedirects,
)
from wirehawk.client.auth import AuthFlow
from wirehawk.client.interceptor import active_interceptor
from wirehawk.http import URL, Address
from wirehawk.testing import UNSET, Call, MockResponse, MockRouter, UnmatchedRequestError
from wirehawk.testing.mock import _is_loopback
from wirehawk.web import Application, Response, SyncRequest, json_response

API = "https://api.test"


@pytest.fixture
def mock() -> MockRouter:
    # These tests provoke unmatched requests on purpose (and catch the error).
    with MockRouter(assert_all_called=False, assert_all_matched=False) as router:
        yield router


@pytest.fixture
def client() -> SyncClient:
    with SyncClient(trust_env=False) as c:
        yield c


# ---------------------------------------------------------------- responses
def test_json_response_is_a_real_response(mock: MockRouter, client: SyncClient) -> None:
    route = mock.get(f"{API}/users", json=[{"id": 1}], headers={"X-Total": "1"})
    r = client.get(f"{API}/users")
    assert type(r) is wirehawk.client.SyncResponse and isinstance(r, wirehawk.client.Response)
    assert r.status_code == 200 and r.is_success and r.ok
    assert r.json() == [{"id": 1}]
    assert r.headers["x-total"] == "1"
    assert r.headers["content-type"] == "application/json"
    assert r.headers["content-length"] == str(len(r.content))
    assert r.http_version == "HTTP/1.1"
    assert r.url == r.request.url and str(r.url) == f"{API}/users"
    assert r.remote_address == Address("api.test", 443)
    assert r.tls is None
    assert r.history == []
    assert route.called and route.call_count == 1


def test_text_content_and_version(mock: MockRouter, client: SyncClient) -> None:
    mock.get(f"{API}/t", text="héllo", http_version="HTTP/2")
    mock.get(f"{API}/b", content=b"\x00\x01", headers=[("Content-Type", "application/octet-stream")])
    mock.get(f"{API}/s", content="str body", http_version="HTTP/3")
    r = client.get(f"{API}/t")
    assert r.text == "héllo" and r.http_version == "HTTP/2"
    assert r.headers["content-type"] == "text/plain; charset=utf-8"
    assert client.get(f"{API}/b").content == b"\x00\x01"
    r = client.get(f"{API}/s")
    assert r.content == b"str body" and r.http_version == "HTTP/3"


def test_raise_for_status(mock: MockRouter, client: SyncClient) -> None:
    mock.get(f"{API}/missing", status=404, json={"error": "nope"})
    r = client.get(f"{API}/missing")
    assert r.status_code == 404 and r.reason_phrase == "Not Found" and r.is_client_error
    with pytest.raises(HTTPStatusError, match="404 Not Found") as info:
        r.raise_for_status()
    assert info.value.response is r


def test_head_has_no_body(mock: MockRouter, client: SyncClient) -> None:
    mock.head(f"{API}/h", text="body")
    r = client.head(f"{API}/h")
    assert r.content == b"" and r.headers["content-length"] == "4"


def test_mock_response_validation() -> None:
    with pytest.raises(ValueError, match="only one"):
        MockResponse(content=b"x", text="y")
    with pytest.raises(ValueError, match="only one"):
        MockResponse(text="x", json=1)
    with pytest.raises(ValueError, match="only one"):
        MockResponse(chunks=[b"a"], text="x")
    with pytest.raises(ValueError, match="status"):
        MockResponse(42)
    for bad in ("4", "1.1", "HTTP/4"):
        with pytest.raises(ValueError, match=r"http_version must be 'HTTP/1\.1'"):
            MockResponse(http_version=bad)
    r = MockResponse(201, json={"a": 1}, headers={"content-type": "application/vnd+json"})
    assert r.status_code == 201 and r.json_body() == {"a": 1} and r.text_body == '{"a":1}'
    assert dict(r.header_list)["content-type"] == "application/vnd+json"
    assert MockResponse(json=None).content == b"null"


def test_add_validation(mock: MockRouter) -> None:
    with pytest.raises(ValueError, match="only one of callback"):
        mock.get(f"{API}/", exc=ConnectError, callback=lambda r: MockResponse())
    with pytest.raises(ValueError, match="cannot be combined"):
        mock.get(f"{API}/", status=500, exc=ConnectError)
    with pytest.raises(ValueError, match="absolute"):
        mock.get("/relative")
    with pytest.raises(ValueError, match="times"):
        mock.get(f"{API}/", times=0)
    with pytest.raises(ValueError, match="at least one"):
        mock.get(f"{API}/", responses=[])


# ---------------------------------------------------------------- matching
def test_url_matching_rules(mock: MockRouter, client: SyncClient) -> None:
    exact = mock.get(f"{API}/a", text="exact")
    with_query = mock.get(f"{API}/q?b=2&a=1", text="query")
    regex = mock.get(re.compile(r"https://api\.test/items/\d+$"), text="regex")
    any_method = mock.add("*", f"{API}/any", text="any")
    assert client.get(f"{API}/a?page=3").text == "exact"  # no query in the pattern: any query
    assert client.get(f"{API}/q", params={"a": "1", "b": "2"}).text == "query"  # any order
    with pytest.raises(UnmatchedRequestError):
        client.get(f"{API}/q?a=1")
    assert client.get(f"{API}/items/42").text == "regex"
    with pytest.raises(UnmatchedRequestError):
        client.get(f"{API}/items/x")
    assert client.delete(f"{API}/any").text == "any"
    assert client.get("https://API.TEST:443/a").text == "exact"  # host case and default port
    with pytest.raises(UnmatchedRequestError):
        client.get("http://api.test/a")  # scheme differs
    with pytest.raises(UnmatchedRequestError):
        client.post(f"{API}/a")  # method differs
    assert (exact.call_count, with_query.call_count, regex.call_count, any_method.call_count) == (2, 1, 1, 1)


def test_extra_matchers(mock: MockRouter, client: SyncClient) -> None:
    mock.get(f"{API}/p", match_params={"page": 2}, text="page2")
    mock.get(f"{API}/p", text="other")
    mock.post(f"{API}/j", match_json={"name": "x"}, text="json-x")
    mock.post(f"{API}/c", match_content="raw", text="raw")
    mock.get(f"{API}/h", match_headers={"Authorization": "Bearer t"}, text="authed")
    mock.get(f"{API}/f", match=lambda req: req.url.query.startswith("v="), text="pred")
    assert client.get(f"{API}/p", params={"page": 2}).text == "page2"
    assert client.get(f"{API}/p", params={"page": 2, "x": 1}).text == "other"  # params match exactly
    assert client.post(f"{API}/j", json={"name": "x"}).text == "json-x"
    with pytest.raises(UnmatchedRequestError):
        client.post(f"{API}/j", json={"name": "y"})
    with pytest.raises(UnmatchedRequestError):
        client.post(f"{API}/j", content=b"not json")
    assert client.post(f"{API}/c", content=b"raw").text == "raw"
    assert client.get(f"{API}/h", headers={"authorization": "Bearer t"}).text == "authed"
    with pytest.raises(UnmatchedRequestError):
        client.get(f"{API}/h")
    assert client.get(f"{API}/f?v=1").text == "pred"


def test_unmatched_error_lists_routes(mock: MockRouter, client: SyncClient) -> None:
    mock.get(f"{API}/users", json=[], name="users")
    mock.post(re.compile("https://api.test/x"), match_json={"a": 1}, times=2)
    with pytest.raises(UnmatchedRequestError) as info:
        client.get(f"{API}/nope")
    message = str(info.value)
    assert f"GET {API}/nope" in message
    assert "[users] GET https://api.test/users called 0x" in message
    assert "POST https://api.test/x (json={'a': 1}) called 0x of 2" in message
    assert isinstance(info.value, AssertionError)
    assert mock.unmatched == [info.value.request]
    with pytest.raises(AssertionError, match=f"matched no wirehawk mock route:\n  - GET {API}/nope"):
        mock.assert_all_matched()
    quiet = MockRouter(assert_all_called=False, assert_all_matched=False)
    with quiet, pytest.raises(UnmatchedRequestError, match="no routes registered"):
        client.get(f"{API}/nope")


def test_swallowed_unmatched_request_fails_on_exit(client: SyncClient) -> None:
    with pytest.raises(AssertionError, match="matched no wirehawk mock route"), MockRouter() as router:
        with contextlib.suppress(Exception):  # the code under test hides the error ...
            client.get(f"{API}/nope")
        assert router.unmatched  # ... but the router remembers it


# ---------------------------------------------------------------- side effects
def test_exceptions(mock: MockRouter, client: SyncClient) -> None:
    mock.get(f"{API}/timeout", exc=ConnectTimeout("connect timed out"))
    route = mock.get(f"{API}/read", exc=ReadTimeout)
    with pytest.raises(ConnectTimeout, match="connect timed out"):
        client.get(f"{API}/timeout")
    with pytest.raises(ReadTimeout, match="mocked exception"):
        client.get(f"{API}/read")
    assert route.called
    assert isinstance(route.calls[0].exception, ReadTimeout) and route.calls[0].response is None


def test_sequences_and_times(mock: MockRouter, client: SyncClient) -> None:
    seq = mock.get(f"{API}/job", responses=[MockResponse(202), ConnectError, MockResponse(200, json={"done": True})])
    assert client.get(f"{API}/job").status_code == 202
    with pytest.raises(ConnectError):
        client.get(f"{API}/job")
    assert client.get(f"{API}/job").json() == {"done": True}
    with pytest.raises(UnmatchedRequestError, match="called 3x of 3"):
        client.get(f"{API}/job")
    assert seq.call_count == 3

    once = mock.get(f"{API}/once", text="first", times=1)
    mock.get(f"{API}/once", text="later")
    assert [client.get(f"{API}/once").text for _ in range(3)] == ["first", "later", "later"]
    assert once.call_count == 1

    last_repeats = mock.get(f"{API}/r", responses=[MockResponse(500), MockResponse(200)], times=4)
    assert [client.get(f"{API}/r").status_code for _ in range(4)] == [500, 200, 200, 200]
    last_repeats.reset()
    assert client.get(f"{API}/r").status_code == 500


def test_callbacks(mock: MockRouter, client: SyncClient) -> None:
    def echo(request: Request) -> MockResponse:
        return MockResponse(200, content=request.content or b"", headers={"X-Method": request.method})

    mock.post(f"{API}/echo", callback=echo)
    mock.get(f"{API}/bad", callback=lambda r: "not a response")
    mock.get(f"{API}/raises", callback=lambda r: (_ for _ in ()).throw(ConnectTimeout("cb")))
    r = client.post(f"{API}/echo", content=b"ping")
    assert r.content == b"ping" and r.headers["x-method"] == "POST"
    with pytest.raises(TypeError, match="expected a MockResponse"):
        client.get(f"{API}/bad")
    with pytest.raises(ConnectTimeout, match="cb"):
        client.get(f"{API}/raises")


def test_async_callback_needs_async_client(mock: MockRouter, client: SyncClient) -> None:
    async def cb(request: Request) -> MockResponse:
        return MockResponse(text="async")

    mock.get(f"{API}/a", callback=cb)
    with pytest.raises(TypeError, match="blocking SyncClient"):
        client.get(f"{API}/a")

    async def main() -> str:
        async with AsyncClient(trust_env=False) as c:
            return (await c.get(f"{API}/a")).text

    assert asyncio.run(main()) == "async"


async def test_async_client(mock: MockRouter) -> None:
    async def slow(request: Request) -> MockResponse:
        await asyncio.sleep(0)
        return MockResponse(201, json={"ok": True})

    mock.post(f"{API}/items", callback=slow)
    mock.get(f"{API}/down", exc=ConnectTimeout("t"))
    mock.get(f"{API}/stream", chunks=[b"line1\n", b"line", b"2\n"])
    async with AsyncClient(trust_env=False) as c:
        r = await c.post(f"{API}/items", json={"a": 1})
        assert r.status_code == 201 and r.json() == {"ok": True}
        with pytest.raises(ConnectTimeout):
            await c.get(f"{API}/down")
        async with c.stream("GET", f"{API}/stream") as r:
            assert "content-length" not in r.headers
            assert [line async for line in r.iter_lines()] == ["line1", "line2"]
        async with c.stream("GET", f"{API}/stream") as r:
            assert await r.read() == b"line1\nline2\n"
        r = await c.get(f"{API}/stream")
        assert r.content == b"line1\nline2\n"
    assert mock.call_count == 5


def test_mock_responses_follow_the_sync_form(mock: MockRouter, client: SyncClient) -> None:
    mock.get(f"{API}/old", status=302, headers={"Location": f"{API}/new"})
    mock.get(f"{API}/new", chunks=[b"a", b"b"])
    mock.get(f"{API}/gone", status=410)
    mock.get(f"{API}/auth", responses=[MockResponse(401), MockResponse(200)])
    r = client.get(f"{API}/old")
    assert type(r) is SyncResponse and [type(h) for h in r.history] == [SyncResponse]
    with client.stream("GET", f"{API}/old") as streamed:
        assert type(streamed) is SyncResponse and type(streamed.history[0]) is SyncResponse
        assert list(streamed.iter_bytes()) == [b"a", b"b"]
    with pytest.raises(HTTPStatusError) as info:
        client.get(f"{API}/gone").raise_for_status()
    assert type(info.value.response) is SyncResponse
    seen: list[type] = []

    class Recording(Auth):
        def auth_flow(self, request: Request) -> AuthFlow:
            response = yield request
            seen.append(type(response))
            if response.status_code == 401:
                retried = yield request
                seen.append(type(retried))

    assert type(client.get(f"{API}/auth", auth=Recording())) is SyncResponse
    assert seen == [SyncResponse, SyncResponse]


async def test_mock_responses_follow_the_async_form(mock: MockRouter) -> None:
    mock.get(f"{API}/old", status=302, headers={"Location": f"{API}/new"})
    mock.get(f"{API}/new", chunks=[b"a", b"b"])
    mock.get(f"{API}/gone", status=410)
    mock.get(f"{API}/auth", responses=[MockResponse(401), MockResponse(200)])
    seen: list[type] = []

    class Recording(Auth):
        def auth_flow(self, request: Request) -> AuthFlow:
            response = yield request
            seen.append(type(response))
            if response.status_code == 401:
                retried = yield request
                seen.append(type(retried))

    async with AsyncClient(trust_env=False) as c:
        r = await c.get(f"{API}/old")
        assert type(r) is AsyncResponse and [type(h) for h in r.history] == [AsyncResponse]
        async with c.stream("GET", f"{API}/old") as streamed:
            assert type(streamed) is AsyncResponse and type(streamed.history[0]) is AsyncResponse
            assert [chunk async for chunk in streamed.iter_bytes()] == [b"a", b"b"]
        with pytest.raises(HTTPStatusError) as info:
            (await c.get(f"{API}/gone")).raise_for_status()
        assert type(info.value.response) is AsyncResponse
        assert type(await c.get(f"{API}/auth", auth=Recording())) is AsyncResponse
    assert seen == [AsyncResponse, AsyncResponse]


def test_sync_streaming(mock: MockRouter, client: SyncClient) -> None:
    mock.get(f"{API}/s", chunks=[b"a", b"", b"bc"])
    mock.get(f"{API}/plain", text="whole")
    with client.stream("GET", f"{API}/s") as r:
        assert list(r.iter_bytes()) == [b"a", b"bc"]
    with client.stream("GET", f"{API}/plain") as r:
        assert r.read() == b"whole"
    with client.stream("GET", f"{API}/s") as r:
        pass  # closing early cancels the stream
    mock.head(f"{API}/s", chunks=[b"x"])
    with client.stream("HEAD", f"{API}/s") as r:
        assert r.read() == b""


# ---------------------------------------------------------------- client logic still applies
def test_redirects_follow_the_normal_client_logic(mock: MockRouter, client: SyncClient) -> None:
    mock.post(f"{API}/old", status=302, headers={"Location": "/new"})
    new = mock.get(f"{API}/new", text="moved")
    mock.get(f"{API}/away", status=307, headers={"Location": "https://other.test/x"})
    other = mock.get("https://other.test/x", text="other")
    mock.get(f"{API}/loop", status=302, headers={"Location": "/loop"})

    r = client.post(f"{API}/old", content=b"data", auth=("u", "p"))
    assert r.text == "moved" and [h.status_code for h in r.history] == [302]
    assert new.calls[0].request.content is None  # 302 + POST becomes GET without body
    assert new.calls[0].request.headers["authorization"].startswith("Basic ")

    assert client.get(f"{API}/away", auth=BasicAuth("u", "p")).text == "other"
    assert "authorization" not in other.calls[0].request.headers  # dropped across origins

    r = client.post(f"{API}/old", follow_redirects=False)
    assert r.status_code == 302 and r.is_redirect
    with pytest.raises(TooManyRedirects):
        client.get(f"{API}/loop")


def test_cookies_are_stored_and_sent(mock: MockRouter, client: SyncClient) -> None:
    mock.post(f"{API}/login", headers=[("Set-Cookie", "session=abc; Path=/"), ("Set-Cookie", "theme=dark")])
    me = mock.get(f"{API}/me", json={"user": "u"})
    client.post(f"{API}/login")
    client.get(f"{API}/me")
    assert "session=abc" in me.calls[0].request.headers["cookie"]
    assert "theme=dark" in me.calls[0].request.headers["cookie"]


def test_digest_auth_flow(mock: MockRouter, client: SyncClient) -> None:
    challenge = 'Digest realm="r", nonce="abc", qop="auth", algorithm=SHA-256'

    def server(request: Request) -> MockResponse:
        auth = request.headers.get("authorization", "")
        if not auth.startswith("Digest "):
            return MockResponse(401, headers={"WWW-Authenticate": challenge})
        assert 'username="u"' in auth and 'realm="r"' in auth
        return MockResponse(200, text="secret")

    route = mock.get(f"{API}/private", callback=server)
    r = client.get(f"{API}/private", auth=DigestAuth("u", "p"))
    assert r.text == "secret" and route.call_count == 2


def test_connect_retries_apply(mock: MockRouter) -> None:
    route = mock.get(f"{API}/flaky", responses=[ConnectError("down"), ConnectError("down"), MockResponse(text="up")])
    with SyncClient(trust_env=False, retries=RetryConfig(connect_retries=2, backoff_factor=0)) as c:
        assert c.get(f"{API}/flaky").text == "up"
    assert route.call_count == 3

    async def main() -> str:
        route.reset()
        async with AsyncClient(trust_env=False, retries=RetryConfig(connect_retries=2, backoff_factor=0)) as c:
            return (await c.get(f"{API}/flaky")).text

    assert asyncio.run(main()) == "up"


def test_module_level_api_and_base_url(mock: MockRouter) -> None:
    mock.get(f"{API}/v1/users", json=[])
    assert wirehawk.get(f"{API}/v1/users").json() == []
    with SyncClient(base_url=f"{API}/v1", trust_env=False) as c:
        assert c.get("users").json() == []


# ---------------------------------------------------------------- router state and lifecycle
def test_calls_history(mock: MockRouter, client: SyncClient) -> None:
    route = mock.get(f"{API}/a", text="a")
    client.get(f"{API}/a", params={"x": 1})
    assert mock.called and mock.call_count == 1
    (call,) = mock.calls
    assert isinstance(call, Call)
    assert call.method == "GET" and call.url == f"{API}/a?x=1"
    assert call.route is route and call.response is route.responses[0] and call.exception is None
    assert "route" not in repr(call)
    mock.reset()
    assert not mock.calls and not route.called
    mock.clear()
    assert mock.routes == []


def test_assert_all_called() -> None:
    router = MockRouter()
    router.get(f"{API}/used")
    router.get(f"{API}/unused", name="spare")
    with pytest.raises(AssertionError, match=r"never called:\n  - \[spare\] GET https://api.test/unused"):
        with router, SyncClient(trust_env=False) as c:
            c.get(f"{API}/used")
    assert router.uncalled_routes()[0].name == "spare"
    # no check when the block raised
    with pytest.raises(KeyError), MockRouter() as other:
        other.get(f"{API}/x")
        raise KeyError


def test_install_nesting_and_restart() -> None:
    assert active_interceptor() is None
    outer = MockRouter(assert_all_called=False)
    with outer:
        assert outer.active and active_interceptor() is outer
        with MockRouter(assert_all_called=False) as inner:
            assert active_interceptor() is inner
        assert active_interceptor() is outer
        with pytest.raises(RuntimeError, match="already started"):
            outer.start()
    assert active_interceptor() is None and not outer.active
    outer.stop()  # no-op
    assert repr(outer) == "<MockRouter routes=0 calls=0>"


def test_concurrent_requests_consume_a_sequence_in_order(mock: MockRouter, client: SyncClient) -> None:
    n = 40
    mock.get(f"{API}/n", responses=[MockResponse(text=str(i)) for i in range(n)])
    seen: list[str] = []
    lock = threading.Lock()

    def worker() -> None:
        for _ in range(n // 4):
            text = client.get(f"{API}/n").text
            with lock:
                seen.append(text)

    threads = [threading.Thread(target=worker) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert sorted(seen, key=int) == [str(i) for i in range(n)]


# ---------------------------------------------------------------- passthrough
def _server_app() -> Application:
    app = Application()

    @app.get("/real")
    def real(request: SyncRequest) -> Response:
        return json_response({"real": True})

    return app


def test_loopback_passes_through_by_default(mock: MockRouter, client: SyncClient) -> None:
    from wirehawk.testing import SyncTestServer

    mock.get("http://127.0.0.1/mocked", text="mocked")  # explicit routes still win
    with SyncTestServer(_server_app()) as server:
        assert client.get(server.url("/real")).json() == {"real": True}
        assert client.get(f"http://localhost:{server.port}/real").json() == {"real": True}
    assert client.get("http://127.0.0.1/mocked").text == "mocked"
    assert [c.url for c in mock.calls] == ["http://127.0.0.1/mocked"]


def test_passthrough_options(client: SyncClient) -> None:
    from wirehawk.testing import SyncTestClient, SyncTestServer

    with SyncTestServer(_server_app()) as server:
        with MockRouter(passthrough_loopback=False, assert_all_matched=False) as mock:
            with pytest.raises(UnmatchedRequestError):
                client.get(server.url("/real"))
            # test clients are never intercepted
            with SyncTestClient(server) as tc:
                assert tc.get("/real").json() == {"real": True}
            mock.add_passthrough(server.url("/real"))
            assert client.get(server.url("/real")).status_code == 200
        with MockRouter(passthrough_loopback=False, passthrough=[re.compile(r"http://127\.0\.0\.1:\d+/")]):
            assert client.get(server.url("/real")).status_code == 200


def test_is_loopback() -> None:
    assert _is_loopback("localhost") and _is_loopback("app.localhost") and _is_loopback("127.0.0.9")
    assert _is_loopback("::1") and _is_loopback("[::1]")
    assert not _is_loopback("api.test") and not _is_loopback("10.0.0.1")


def test_verb_helpers_and_catch_all(mock: MockRouter, client: SyncClient) -> None:
    for verb in ("put", "patch", "delete", "options"):
        getattr(mock, verb)(f"{API}/v", text=verb)
        assert client.request(verb.upper(), f"{API}/v").text == verb
    mock.post(f"{API}/c", match_content=b"exact", text="c")
    catch_all = mock.add(None, None, status=418)
    assert client.post(f"{API}/c", content=b"other").status_code == 418  # content differs
    assert client.get("https://anything.test/x").status_code == 418
    assert catch_all.call_count == 2
    assert repr(UNSET) == "UNSET" and MockResponse(content="s").content == b"s"  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("url", "passes"),
    [
        ("https://api.example.com/", True),
        ("https://API.example.com:443/v1/x", True),
        ("https://api.example.com.other.test/", False),  # a plain string prefix matched this
        ("https://api.example.com:8443/", False),
        ("http://api.example.com/", False),
        ("https://api.example.com@evil.test/", False),
    ],
)
def test_passthrough_prefix_compares_the_origin(url: str, passes: bool) -> None:
    router = MockRouter(passthrough_loopback=False, passthrough=["https://api.example.com"])
    assert router._passes_through(Request("GET", URL.parse(url))) is passes


@pytest.mark.parametrize(
    ("prefix", "path", "passes"),
    [
        ("/v1", "/v1", True),
        ("/v1", "/v1/users", True),
        ("/v1", "/v10", False),
        ("/v1", "/v1x/users", False),
        ("/v1/", "/v1/users", True),
        ("/v1/", "/v1", False),
        ("/", "/anything", True),
    ],
)
def test_passthrough_prefix_path_ends_at_a_segment(prefix: str, path: str, passes: bool) -> None:
    router = MockRouter(passthrough_loopback=False)
    router.add_passthrough("https://real.example" + prefix)
    assert router._passes_through(Request("GET", URL.parse("https://real.example" + path))) is passes


@pytest.mark.parametrize("prefix", ["/relative", "https://real.example/?q=1", "https://real.example/#f"])
def test_passthrough_prefix_must_be_an_absolute_url(prefix: str) -> None:
    with pytest.raises(ValueError, match="expected scheme://host"):
        MockRouter(passthrough=[prefix])


def test_passthrough_prefix_mismatch(client: SyncClient) -> None:
    with MockRouter(assert_all_called=False, assert_all_matched=False, passthrough=["https://elsewhere.test/"]):
        with pytest.raises(UnmatchedRequestError):
            client.get(f"{API}/x")


async def test_streamed_request_matchers(mock: MockRouter, client: SyncClient) -> None:
    async def chunks():
        yield b"ra"
        yield b"w"

    mock.post(f"{API}/upload", match_content=b"raw", text="ok")
    assert client.post(f"{API}/upload", content=iter([b"ra", b"w"])).text == "ok"
    async with AsyncClient(trust_env=False) as ac:
        assert (await ac.post(f"{API}/upload", content=chunks())).text == "ok"


def test_match_is_a_plain_function():
    """The coroutine of an ``async def`` is true: the route would answer every request."""

    async def later(request: Request) -> bool:
        raise AssertionError("asked")

    with pytest.raises(TypeError, match="match must be a plain def"):
        MockRouter().add("GET", "https://api.example/", match=later)


@pytest.mark.filterwarnings("error")
def test_match_that_returns_a_coroutine():
    async def later() -> bool:
        raise AssertionError("awaited")

    router = MockRouter(assert_all_called=False)
    router.add("GET", "https://api.example/", match=lambda request: later())
    with router, SyncClient(trust_env=False) as c, pytest.raises(TypeError, match="returned an awaitable"):
        c.get("https://api.example/")
