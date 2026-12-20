"""Static typing checks for pytest-wirehawk's client factories (mypy, not pytest)."""

from __future__ import annotations

from wirehawk.client import BasicAuth, ClientConfig
from wirehawk.testing import (
    SyncTestClient,
    TestClient,
    WirehawkClientFactory,
    WirehawkSyncClientFactory,
)
from wirehawk.web import Application

app = Application()
config = ClientConfig(trust_env=False)


async def client_factory(wirehawk_client: WirehawkClientFactory) -> None:
    await wirehawk_client(app, config=config, auth=("u", "p"), cookies={"k": "v"}, http2=True)
    await wirehawk_client(app, auth=BasicAuth("u", "p"))
    await wirehawk_client(app, nonsense=True)  # type: ignore[call-arg]


def sync_client_factory(wirehawk_sync_client: WirehawkSyncClientFactory) -> None:
    wirehawk_sync_client(app, config=config, auth=("u", "p"), cookies={"k": "v"}, timeout=5)


def direct_clients() -> None:
    TestClient(app, config=config, auth=("u", "p"), cookies={"k": "v"}, verify=False)
    SyncTestClient(app, config=config, auth=("u", "p"), cookies={"k": "v"})


async def mocked_requests() -> None:
    from wirehawk.http import Address
    from wirehawk.testing import make_mocked_request, make_mocked_sync_request
    from wirehawk.web import Request, SyncRequest

    req: Request = make_mocked_request("GET", "/", {"X": "1"}, match_info={"id": "1"}, app=app, remote="10.0.0.1")
    body: bytes = await req.read()
    sreq: SyncRequest = make_mocked_sync_request("POST", "/", [("X", "1")], remote=Address("::1", 1), body=b"{}")
    sbody: bytes = sreq.read()
    req.abort(connection=True)
    sreq.abort()
    aborted: bool = req.aborted or sreq.aborted
    make_mocked_request("GET", "/", body="text")  # type: ignore[arg-type]
    del body, sbody, aborted
