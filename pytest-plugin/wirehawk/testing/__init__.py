"""Test helpers for wirehawk (the ``pytest-wirehawk`` distribution).

* Server testing (needs ``wirehawk-server``): :class:`TestServer`,
  :class:`TestClient`, :class:`SyncTestClient` and the pytest fixtures
  ``wirehawk_server``, ``wirehawk_client``, ``wirehawk_sync_client`` and
  ``wirehawk_unused_port``.
* Client mocking: :class:`MockRouter` (the ``wirehawk_mock`` fixture),
  :class:`MockResponse`, :class:`MockRoute`, :class:`Call`.
* Fixture types for annotations: :class:`WirehawkServerFactory`,
  :class:`WirehawkClientFactory`, :class:`WirehawkSyncClientFactory`.

The pytest fixtures are registered automatically (``pytest11`` entry point).
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from .factories import ServerOptions, WirehawkClientFactory, WirehawkServerFactory, WirehawkSyncClientFactory
from .mock import UNSET, Call, MockResponse, MockRoute, MockRouter, UnmatchedRequestError

if TYPE_CHECKING:
    from .server import SyncTestClient, TestClient, TestServer

__all__ = [
    "UNSET",
    "Call",
    "MockResponse",
    "MockRouter",
    "MockRoute",
    "ServerOptions",
    "SyncTestClient",
    "TestClient",
    "TestServer",
    "UnmatchedRequestError",
    "WirehawkClientFactory",
    "WirehawkServerFactory",
    "WirehawkSyncClientFactory",
]

_SERVER_NAMES = frozenset({"SyncTestClient", "TestClient", "TestServer"})


def __getattr__(name: str) -> Any:
    # The server helpers import wirehawk.web lazily: mocking works with the client alone.
    if name in _SERVER_NAMES:
        from . import server

        return getattr(server, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
