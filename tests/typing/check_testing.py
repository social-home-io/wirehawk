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
