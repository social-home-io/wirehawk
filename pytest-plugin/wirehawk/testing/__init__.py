"""Test helpers for wirehawk (the ``pytest-wirehawk`` distribution).

* Server testing (needs ``wirehawk-server``): :class:`TestServer`,
  :class:`TestClient`, :class:`SyncTestClient` and the pytest fixtures
  ``wirehawk_server``, ``wirehawk_client``, ``wirehawk_sync_client`` and
  ``wirehawk_unused_port``.
* Requests without a server (unit tests of middlewares and views):
  :func:`make_mocked_request` (``Request``) and :func:`make_mocked_sync_request`
  (``SyncRequest``).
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
    from .mocked_request import make_mocked_request, make_mocked_sync_request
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
    "make_mocked_request",
    "make_mocked_sync_request",
]

_SERVER_NAMES = frozenset({"SyncTestClient", "TestClient", "TestServer"})
_MOCKED_REQUEST_NAMES = frozenset({"make_mocked_request", "make_mocked_sync_request"})


def __getattr__(name: str) -> Any:
    # The server helpers import wirehawk.web lazily: mocking works with the client alone.
    if name in _SERVER_NAMES:
        from . import server

        return getattr(server, name)
    if name in _MOCKED_REQUEST_NAMES:
        from . import mocked_request

        return getattr(mocked_request, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
