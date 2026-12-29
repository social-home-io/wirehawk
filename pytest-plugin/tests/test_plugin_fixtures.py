"""Fixture behaviour seen from a user's test suite (pytester runs)."""

from __future__ import annotations

import pytest

pytestmark = pytest.mark.filterwarnings("ignore::pytest.PytestAssertRewriteWarning")

INI = """
[pytest]
asyncio_mode = auto
asyncio_default_fixture_loop_scope = function
"""

APP = """
import os
import socket
import stat

from wirehawk.web import Application, AsyncRequest, Response, SyncRequest, json_response

app = Application()


@app.get("/hello/{name}")
async def hello(request: AsyncRequest) -> Response:
    return Response(text=f"hello {request.match_info['name']}")


@app.get("/sync")
def sync_handler(request: SyncRequest) -> Response:
    return json_response({"sync": True})


def port_closed(port):
    # Whether this process listens on it no more: another one may have got it since.
    for fd in os.listdir("/dev/fd"):
        try:
            if not stat.S_ISSOCK(os.fstat(int(fd)).st_mode):
                continue
            copy = os.dup(int(fd))
            try:
                s = socket.socket(fileno=copy)
            except OSError:  # one of macOS's own, which Python can't take
                os.close(copy)
                continue
            with s:
                if s.family not in (socket.AF_INET, socket.AF_INET6) or s.getsockname()[1] != port:
                    continue
                try:
                    s.getpeername()  # a connection has a peer, a listener has none
                except OSError:
                    return False
        except OSError:  # closed meanwhile
            continue
    return True
"""


@pytest.fixture
def run(pytester: pytest.Pytester, plugin_args: list[str]):
    pytester.makeini(INI)
    pytester.makepyfile(myapp=APP)

    def runner(source: str, *args: str) -> pytest.RunResult:
        pytester.makepyfile(test_user=source)
        return pytester.runpytest_inprocess("-p", "no:cacheprovider", *plugin_args, *args)

    return runner


def test_fixtures_are_registered(pytester: pytest.Pytester, plugin_args: list[str]) -> None:
    pytester.makeini(INI)
    result = pytester.runpytest_inprocess("--fixtures", *plugin_args)
    for name in (
        "wirehawk_async_server",
        "wirehawk_sync_server",
        "wirehawk_async_client",
        "wirehawk_sync_client",
        "wirehawk_unused_port",
        "wirehawk_mock",
    ):
        result.stdout.fnmatch_lines([f"{name}*"])
    result = pytester.runpytest_inprocess("--markers", *plugin_args)
    result.stdout.fnmatch_lines(["@pytest.mark.wirehawk_mock(assert_all_called=True*"])


def test_server_fixtures_and_teardown(run) -> None:
    result = run(
        """
from wirehawk.web import ExecutionMode
from myapp import app, port_closed

PORTS = []

async def test_client(wirehawk_async_client):
    client = await wirehawk_async_client(app)
    assert (await client.get("/hello/x")).text == "hello x"
    assert (await client.get("/sync")).json() == {"sync": True}
    PORTS.append(client.server.port)

async def test_server(wirehawk_async_server, wirehawk_async_client):
    server = await wirehawk_async_server(app)
    client = await wirehawk_async_client(server)
    assert (await client.get("/hello/y")).status_code == 200
    PORTS.append(server.port)

def test_sync(wirehawk_sync_client):
    client = wirehawk_sync_client(app)
    assert client.get("/hello/z").text == "hello z"
    PORTS.append(client.server.port)

def test_sync_server(wirehawk_sync_server, wirehawk_sync_client):
    server = wirehawk_sync_server(app)
    client = wirehawk_sync_client(server)
    assert client.get("/hello/w").text == "hello w"
    PORTS.append(server.port)

def test_sync_server_threaded(wirehawk_sync_server):
    from wirehawk.client import SyncClient
    from wirehawk.web import Application, Response

    threaded = Application()
    threaded.get("/")(lambda request: Response(text="threaded"))
    server = wirehawk_sync_server(threaded, mode=ExecutionMode.THREADED)
    with SyncClient(trust_env=False) as c:
        assert c.get(server.url("/")).text == "threaded"
    PORTS.append(server.port)
    assert not port_closed(server.port)

def test_all_closed():
    assert len(PORTS) == 5
    assert all(port_closed(p) for p in PORTS)
"""
    )
    result.assert_outcomes(passed=6)


def test_mock_fixture_passes_and_records(run) -> None:
    result = run(
        """
import wirehawk
from wirehawk.client import AsyncClient

def test_sync(wirehawk_mock):
    route = wirehawk_mock.get("https://api.test/users", json=[1])
    assert wirehawk.get("https://api.test/users").json() == [1]
    assert route.called

async def test_async(wirehawk_mock):
    wirehawk_mock.post("https://api.test/items", status=201)
    async with AsyncClient() as c:
        assert (await c.post("https://api.test/items", json={})).status_code == 201
    assert len(wirehawk_mock.calls) == 1

def test_mock_is_removed_after_the_test():
    from wirehawk.client.interceptor import active_interceptor
    assert active_interceptor() is None
"""
    )
    result.assert_outcomes(passed=3)


def test_uncalled_routes_fail_at_teardown(run) -> None:
    result = run(
        """
def test_unused(wirehawk_mock):
    wirehawk_mock.get("https://api.test/never", name="never")
"""
    )
    result.assert_outcomes(passed=1, errors=1)
    result.stdout.fnmatch_lines(
        ["*ERROR at teardown of test_unused*", "*never called*", "*[[]never[]] GET https://api.test/never*"]
    )


def test_marker_opts_out_and_failed_tests_do_not_add_errors(run) -> None:
    result = run(
        """
import pytest
import wirehawk

pytestmark = pytest.mark.wirehawk_mock(assert_all_called=False)

def test_module_marker(wirehawk_mock):
    wirehawk_mock.get("https://api.test/optional")

@pytest.mark.wirehawk_mock(assert_all_called=True)
def test_closest_marker_wins(wirehawk_mock):
    wirehawk_mock.get("https://api.test/required")

@pytest.mark.wirehawk_mock(assert_all_called=True)
def test_failing_test_reports_only_its_failure(wirehawk_mock):
    wirehawk_mock.get("https://api.test/unused")
    assert False, "own failure"

def test_unmatched_request(wirehawk_mock):
    wirehawk_mock.get("https://api.test/a")
    wirehawk.get("https://api.test/b")

@pytest.mark.wirehawk_mock("positional")
def test_bad_marker(wirehawk_mock):
    pass
"""
    )
    result.assert_outcomes(passed=2, failed=2, errors=2)
    out = result.stdout.str()
    assert "ERROR at teardown of test_closest_marker_wins" in out
    assert "ERROR at setup of test_bad_marker" in out and "keyword arguments only" in out
    assert "own failure" in out and "ERROR at teardown of test_failing_test" not in out
    assert "no wirehawk mock route matches GET https://api.test/b" in out
    assert "ERROR at teardown of test_unmatched_request" not in out


def test_swallowed_unmatched_request_fails_at_teardown(run) -> None:
    result = run(
        """
import pytest
import wirehawk

def swallow(url):
    try:
        wirehawk.get(url)
    except Exception:
        pass

def test_swallowed(wirehawk_mock):
    swallow("https://api.test/hidden")

@pytest.mark.wirehawk_mock(assert_all_matched=False)
def test_opted_out(wirehawk_mock):
    swallow("https://api.test/hidden")
"""
    )
    result.assert_outcomes(passed=2, errors=1)
    result.stdout.fnmatch_lines(
        ["*ERROR at teardown of test_swallowed*", "*matched no wirehawk mock route*", "*GET https://api.test/hidden*"]
    )


def test_marker_passthrough_options(run) -> None:
    result = run(
        """
import pytest
from wirehawk.client import SyncClient
from wirehawk.testing import UnmatchedRequestError
from myapp import app

@pytest.mark.wirehawk_mock(passthrough_loopback=False, assert_all_matched=False)
def test_loopback_intercepted(wirehawk_mock, wirehawk_sync_client):
    tc = wirehawk_sync_client(app)
    assert tc.get("/sync").status_code == 200  # the test client bypasses the mock
    with SyncClient() as c, pytest.raises(UnmatchedRequestError):
        c.get(tc.url("/sync"))

def test_server_calls_out_to_mocked_api(wirehawk_mock, wirehawk_sync_client):
    from wirehawk.web import Application, SyncRequest, json_response
    import wirehawk

    proxy = Application()

    @proxy.get("/weather")
    def weather(request: SyncRequest):
        upstream = wirehawk.get("https://weather.test/today").json()
        return json_response({"proxied": upstream})

    wirehawk_mock.get("https://weather.test/today", json={"sky": "clear"})
    client = wirehawk_sync_client(proxy)
    assert client.get("/weather").json() == {"proxied": {"sky": "clear"}}
"""
    )
    result.assert_outcomes(passed=2)


def test_strict_asyncio_mode_with_marker(pytester: pytest.Pytester, plugin_args: list[str]) -> None:
    pytester.makeini("[pytest]\nasyncio_mode = strict\nasyncio_default_fixture_loop_scope = function\n")
    pytester.makepyfile(myapp=APP)
    pytester.makepyfile(
        test_user="""
import pytest
from myapp import app

@pytest.mark.asyncio
async def test_client(wirehawk_async_client):
    client = await wirehawk_async_client(app)
    assert (await client.get("/hello/s")).text == "hello s"
"""
    )
    result = pytester.runpytest_inprocess("-p", "no:cacheprovider", *plugin_args)
    result.assert_outcomes(passed=1)
