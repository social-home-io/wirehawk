"""Fixtures of the SniTun connector's tests (``snitun_testing.py`` has what they are made of)."""

from __future__ import annotations

import os
from collections.abc import Callable, Iterator
from typing import Any

import pytest

try:
    import wirehawk.plugins.snitun  # noqa: F401
except ImportError:
    # CI and the wheel tests set this: there a missing plugin is a failure.
    if os.environ.get("WH_PLUGINS_REQUIRED") == "1":
        raise
    collect_ignore_glob = ["test_snitun_connector*.py", "test_snitun_api.py"]
    FORMS: list[Any] = []
else:
    from snitun_testing import FORMS, PKI, Reference, Rig, make_pki, reference_available


@pytest.fixture(scope="session")
def pki(tmp_path_factory: pytest.TempPathFactory) -> PKI:
    return make_pki(tmp_path_factory.mktemp("snitun-pki"))


@pytest.fixture(scope="session")
def shared_reference() -> Iterator[Reference]:
    """One server for the tests that leave it running; each tunnel has its own name on it."""
    if not reference_available():
        pytest.skip("needs the reference SniTun server (plugin_connector/snitun/tests/requirements-snitun.txt)")
    reference = Reference()
    yield reference
    reference.stop()


@pytest.fixture
def own_reference() -> Iterator[Reference]:
    """A server for one test, which may stop it."""
    if not reference_available():
        pytest.skip("needs the reference SniTun server (plugin_connector/snitun/tests/requirements-snitun.txt)")
    reference = Reference()
    yield reference
    reference.stop()


@pytest.fixture(params=FORMS)
def rig(request: pytest.FixtureRequest, pki: PKI) -> Iterator[Callable[..., Rig]]:
    made: list[Rig] = []

    def make(**config: Any) -> Rig:
        connector, server, mode = request.param
        made.append(Rig(connector, server, mode, config.pop("pki", pki), **config))
        return made[-1]

    yield make
    for one in made:
        one.close()
