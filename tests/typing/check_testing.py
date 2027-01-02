"""Static typing checks for pytest-wirehawk's client factories (mypy, not pytest)."""

from __future__ import annotations

from typing import Any, assert_type

from wirehawk.client import BasicAuth, ClientConfig
from wirehawk.testing import (
    AsyncTestClient,
    SyncTestClient,
    WirehawkAsyncClientFactory,
    WirehawkSyncClientFactory,
)
from wirehawk.web import Application

app = Application()
config = ClientConfig(trust_env=False)


async def client_factory(wirehawk_async_client: WirehawkAsyncClientFactory) -> None:
    await wirehawk_async_client(app, config=config, auth=("u", "p"), cookies={"k": "v"}, http2=True)
    await wirehawk_async_client(app, auth=BasicAuth("u", "p"))
    await wirehawk_async_client(app, nonsense=True)  # type: ignore[call-arg]


def sync_client_factory(wirehawk_sync_client: WirehawkSyncClientFactory) -> None:
    wirehawk_sync_client(app, config=config, auth=("u", "p"), cookies={"k": "v"}, timeout=5)


def direct_clients() -> None:
    AsyncTestClient(app, config=config, auth=("u", "p"), cookies={"k": "v"}, verify=False)
    SyncTestClient(app, config=config, auth=("u", "p"), cookies={"k": "v"})


async def mocked_requests() -> None:
    from wirehawk.http import Address
    from wirehawk.testing import make_mocked_async_request, make_mocked_sync_request
    from wirehawk.web import AsyncRequest, Listener, ListenerKind, SyncRequest

    req: AsyncRequest = make_mocked_async_request(
        "GET", "/", {"X": "1"}, match_info={"id": "1"}, app=app, remote="10.0.0.1"
    )
    body: bytes = await req.read()
    sreq: SyncRequest = make_mocked_sync_request("POST", "/", [("X", "1")], remote=Address("::1", 1), body=b"{}")
    sbody: bytes = sreq.read()
    req.abort(connection=True)
    sreq.abort()
    aborted: bool = req.aborted or sreq.aborted
    make_mocked_async_request("GET", "/", body="text")  # type: ignore[arg-type]
    local = Listener(kind=ListenerKind.UNIX, path="/run/app.sock")
    assert_type(make_mocked_async_request("GET", "/", listener=local).listener, Listener)
    assert_type(make_mocked_sync_request("GET", "/", listener=local).listener, Listener)
    make_mocked_sync_request("GET", "/", listener="unix")  # type: ignore[arg-type]
    cloud = Listener(kind=ListenerKind.ADOPTED, name="cloud")
    assert_type(make_mocked_async_request("GET", "/", listener=cloud, remote="203.0.113.7").listener, Listener)
    assert_type(make_mocked_sync_request("GET", "/", listener=cloud, remote="203.0.113.7").listener.name, str | None)
    assert_type(make_mocked_async_request("GET", "/", disconnected=True).disconnected, bool)
    assert_type(make_mocked_async_request("GET", "/").raw_headers, list[tuple[bytes, bytes]])
    assert_type(make_mocked_sync_request("GET", "/").raw_headers, list[tuple[bytes, bytes]])
    assert_type(make_mocked_async_request("GET", "/").cgi_variables(), dict[str, Any])
    assert_type(make_mocked_sync_request("GET", "/").cgi_variables("/a"), dict[str, Any])
    assert_type(make_mocked_async_request("GET", "/").public_scheme, str)
    assert_type(make_mocked_sync_request("GET", "/").public_scheme, str)
    assert_type(make_mocked_async_request("GET", "/").local_address, Address | None)
    assert_type(make_mocked_sync_request("GET", "/").local_address, Address | None)
    assert_type(make_mocked_sync_request("GET", "/", disconnected=True).disconnected, bool)
    make_mocked_sync_request("GET", "/", disconnected=1)  # type: ignore[arg-type]
    del body, sbody, aborted
