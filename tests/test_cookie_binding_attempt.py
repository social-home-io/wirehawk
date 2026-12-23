"""The first attempted request binds the cookie jar, also when it never reached its server. Loopback only."""

from __future__ import annotations

import asyncio
import threading
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field

import pytest
from wirehawk import AddressBlockedError, ConnectError
from wirehawk.client import AsyncClient, ClientConfig, SyncClient
from wirehawk.client.addresses import IPAddress
from wirehawk.http import URL
from wirehawk.web import Application, AsyncRequest, Response

Form = type[SyncClient] | type[AsyncClient]
BOTH = pytest.mark.parametrize("form", [SyncClient, AsyncClient])
BLOCKED = "127.0.0.1"  # the filter refuses the literal, but not localhost (the same server)


def only_localhost(host: str, address: IPAddress, port: int) -> bool:
    assert address.is_loopback
    return host == "localhost"


def resolver(host: str, port: int) -> list[str]:
    """No lookup leaves this process."""
    if host != "localhost":
        raise OSError(f"no such host: {host}")
    return ["127.0.0.1"]


CFG = ClientConfig(trust_env=False, address_filter=only_localhost, resolver=resolver)


@dataclass
class Server:
    port: int
    #: The Cookie header of each request that arrived.
    cookies: list[str | None] = field(default_factory=list)

    def url(self, host: str, scheme: str = "http") -> str:
        return f"{scheme}://{host}:{self.port}/"


@pytest.fixture
def server(serve) -> Iterator[Server]:
    app = Application()
    seen: list[str | None] = []

    @app.get("/")
    async def index(request: AsyncRequest) -> Response:
        seen.append(request.headers.get("cookie"))
        return Response(text="ok")

    with serve(app) as srv:
        yield Server(srv.server.addresses[0].port, seen)


async def _try(client: SyncClient | AsyncClient, url: str, *, websocket: bool = False) -> Exception | None:
    """Request ``url`` (or open a WebSocket); the error it raised, if any."""
    call: Callable[[str], object] = client.websocket if websocket else client.get
    try:
        if isinstance(client, SyncClient):
            call(url)
        else:
            await call(url)  # type: ignore[misc]
    except ConnectError as exc:
        return exc
    return None


async def _close(client: SyncClient | AsyncClient) -> None:
    if isinstance(client, SyncClient):
        client.close()
    else:
        await client.close()


@BOTH
@pytest.mark.parametrize("initial", [None, {"early": "1"}])
@pytest.mark.parametrize("scheme", ["http", "https", "ws", "wss"])
async def test_refused_first_request_binds(server: Server, form: Form, initial, scheme: str) -> None:
    client = form(CFG, cookies=initial)
    try:
        error = await _try(client, server.url(BLOCKED, scheme), websocket=scheme.startswith("ws"))
        assert isinstance(error, AddressBlockedError)
        client.cookies.set("late", "2")
        # A WebSocket URL counts as the http(s) one of its handshake.
        http = scheme.replace("ws", "http")
        assert client.cookies.origin == URL(scheme=http, host=BLOCKED, port=server.port)
        assert {c.domain for c in client.cookies} == {BLOCKED}
        assert all(c.secure == (http == "https") for c in client.cookies)
        assert await _try(client, server.url("localhost")) is None
        assert server.cookies == [None]  # neither cookie went to the other host
    finally:
        await _close(client)


@BOTH
@pytest.mark.parametrize("initial", [None, {"early": "1"}])
@pytest.mark.parametrize("failure", ["connection", "resolver", "dot"])
async def test_failed_first_request_binds(server: Server, refused_port: int, form: Form, initial, failure: str) -> None:
    # "." names no host for a cookie lookup, but the first request to it still binds the jar.
    host, port = {"connection": (BLOCKED, refused_port), "resolver": ("missing.test", 80), "dot": (".", 80)}[failure]
    client = form(CFG, address_filter=None, cookies=initial)
    try:
        error = await _try(client, f"http://{host}:{port}/")
        assert isinstance(error, ConnectError) and not isinstance(error, AddressBlockedError)
        client.cookies.set("late", "2")
        origin = client.cookies.origin
        assert origin is not None and (origin.scheme, origin.host, origin.effective_port) == ("http", host, port)
        assert [c.domain for c in client.cookies] == [host.removesuffix(".")] * (2 if initial else 1)
        assert await _try(client, server.url("localhost")) is None
        assert server.cookies == [None]
    finally:
        await _close(client)


@BOTH
@pytest.mark.parametrize("how", ["base_url", "bind", "domain"])
async def test_binding_up_front_is_not_changed_by_a_refused_request(server: Server, form: Form, how: str) -> None:
    good = server.url("localhost")
    client = form(CFG, base_url=good if how == "base_url" else None)
    try:
        if how == "bind":
            client.cookies.bind(URL.parse(good))
        client.cookies.set("sid", "s", domain="localhost" if how == "domain" else "")
        assert isinstance(await _try(client, server.url(BLOCKED)), AddressBlockedError)
        assert await _try(client, good) is None
        assert server.cookies == ["sid=s"]
    finally:
        await _close(client)


@BOTH
async def test_one_of_concurrent_first_requests_binds(server: Server, form: Form) -> None:
    refused, good = server.url(BLOCKED), server.url("localhost")
    for turn in range(10):
        client = form(CFG, cookies={"sid": "s"})
        server.cookies.clear()
        urls = [refused, good] * 3 if turn % 2 else [good, refused] * 3
        try:
            if isinstance(client, SyncClient):
                start = threading.Barrier(len(urls))
                errors: dict[int, Exception | None] = {}

                def get(i: int, client=client, start=start, urls=urls, errors=errors) -> None:
                    start.wait(5)
                    errors[i] = asyncio.run(_try(client, urls[i]))

                threads = [threading.Thread(target=get, args=(i,)) for i in range(len(urls))]
                for t in threads:
                    t.start()
                for t in threads:
                    t.join(5)
                results = [errors[i] for i in range(len(urls))]
            else:
                results = await asyncio.gather(*(_try(client, url) for url in urls))
            assert [isinstance(r, AddressBlockedError) for r in results] == [url is refused for url in urls]
            origin = client.cookies.origin
            assert origin in (URL.parse(refused), URL.parse(good))
            # The cookies of one origin, all or nothing: never sent to the host that did not bind the jar.
            assert server.cookies == ["sid=s" if origin == URL.parse(good) else None] * 3
        finally:
            await _close(client)
