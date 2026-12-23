"""``verify=`` of the clients and ``ConnectionPool``: a CA file turns verification on, a bool keeps the CA."""

from __future__ import annotations

import os
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path

import pytest
from wirehawk import ConnectionPool, TLSError
from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion, SyncClient
from wirehawk.tls import TLSConfig
from wirehawk.web import Application, Response

Form = type[SyncClient] | type[AsyncClient]
BOTH = pytest.mark.parametrize("form", [SyncClient, AsyncClient])
#: Everything ``verify=`` leaves alone, each different from its default.
OTHERS = TLSConfig(check_hostname=False, use_system_store=False, ca_data="data", pinned_sha256=("pin",))


async def _tls(form: Form | type[ConnectionPool], config: ClientConfig | None, **options: object) -> TLSConfig:
    """The TLS settings a client or pool made with ``options`` uses (no context is built)."""
    if issubclass(form, AsyncClient):
        async with form(config, **options) as client:
            return client.config.tls
    if issubclass(form, SyncClient):
        with form(config, **options) as client:
            return client.config.tls
    pool = form(config, **options)
    try:
        return pool._config.tls
    finally:
        pool.close()


ALL = pytest.mark.parametrize("form", [SyncClient, AsyncClient, ConnectionPool])


@ALL
@pytest.mark.parametrize("kind", [str, Path])
@pytest.mark.parametrize("source", ["none", "config", "tls first", "verify first"])
async def test_ca_file_turns_verification_on(form, kind: Callable[[str], str | Path], source: str) -> None:
    ca = kind("ca.pem")
    off = replace(OTHERS, verify=False, ca_file="old.pem")
    config, options = None, {"verify": ca}
    if source == "config":
        config = ClientConfig(tls=off)
    elif source == "tls first":
        options = {"tls": off, "verify": ca}
    elif source == "verify first":
        options = {"verify": ca, "tls": off}
    tls = await _tls(form, config, **options)
    base = TLSConfig() if source == "none" else OTHERS
    assert tls == replace(base, verify=True, ca_file=ca)  # nothing else changed


@ALL
@pytest.mark.parametrize("value", [True, False])
@pytest.mark.parametrize("before", [True, False])
@pytest.mark.parametrize("override", [True, False])
async def test_bool_keeps_the_inherited_ca(form, value: bool, before: bool, override: bool) -> None:
    base = replace(OTHERS, verify=before, ca_file="old.pem")
    config = None if override else ClientConfig(tls=base)
    options: dict[str, object] = {"tls": base} if override else {}
    assert await _tls(form, config, verify=value, **options) == replace(base, verify=value)


class AnyPath(os.PathLike):  # type: ignore[type-arg]
    """Gives one path per call, the last one from then on."""

    def __init__(self, *paths: str | bytes) -> None:
        self.paths = paths
        self.calls = 0

    def __fspath__(self) -> str | bytes:
        self.calls += 1
        return self.paths[min(self.calls, len(self.paths)) - 1]


class ChangingPath(Path):
    """A subclass of ``Path`` that gives one path per call, too."""

    calls = 0

    def __fspath__(self) -> str:
        self.calls += 1
        return str(self) if self.calls == 1 else ""


@ALL
@pytest.mark.parametrize("make", [str, AnyPath])
@pytest.mark.parametrize("verify", [True, False])
@pytest.mark.parametrize("source", ["none", "config", "tls first", "verify first"])
async def test_empty_path_is_refused(form, make: Callable[[str], str | AnyPath], verify: bool, source: str) -> None:
    """It is no CA file: taken for "unset", it would replace a private CA by the system's trust store."""
    base = TLSConfig(verify=verify, ca_file="private.pem")
    value = make("")
    config, options = None, {"verify": value}
    if source == "config":
        config = ClientConfig(tls=base)
    elif source == "tls first":
        options = {"tls": base, "verify": value}
    elif source == "verify first":
        options = {"verify": value, "tls": base}
    with pytest.raises(ValueError, match="verify must not be an empty path"):
        await _tls(form, config, **options)


@ALL
@pytest.mark.parametrize("value", [" ", " ca.pem ", Path(""), Path("ca.pem")])
async def test_strings_and_paths_are_kept_as_given(form, value: str | Path) -> None:
    tls = await _tls(form, None, verify=value)
    assert tls.verify and tls.ca_file is value


@ALL
@pytest.mark.parametrize("source", ["none", "config", "override"])
@pytest.mark.parametrize(
    ("make", "path"),
    [
        (lambda: AnyPath("ca.pem", ""), "ca.pem"),
        (lambda: AnyPath(" ca.pem ", "other.pem"), " ca.pem "),
        (lambda: AnyPath("ca.pem", b"ca.pem"), "ca.pem"),
        (lambda: ChangingPath("ca.pem"), "ca.pem"),
    ],
    ids=["then empty", "then another", "then bytes", "Path subclass"],
)
async def test_other_path_objects_are_read_once(form, make: Callable[[], AnyPath], path: str, source: str) -> None:
    """The checked path is the one TLS gets: an empty one later would mean the system's trust store."""
    base = TLSConfig(verify=False, ca_file="old.pem")
    options: dict[str, object] = {"tls": base} if source == "override" else {}
    value = make()
    tls = await _tls(form, ClientConfig(tls=base) if source == "config" else None, verify=value, **options)
    for _ in range(2):  # once for each native context
        native = tls.to_native(server=False)
        assert native.verify and native.ca_file == path
    assert type(tls.ca_file) is str and tls.ca_file == path
    assert value.calls == 1


def test_empty_ca_file_of_tls_config_is_unset() -> None:
    TLSConfig(ca_file="", cert_file="", key_file="", verify=False).build(server=False)


@ALL
@pytest.mark.parametrize(
    "value", [None, 1, 0, 1.5, b"ca.pem", b"", ["ca.pem"], object(), AnyPath(b"ca.pem"), AnyPath(b"")]
)
@pytest.mark.parametrize("config", [None, ClientConfig(tls=TLSConfig(verify=False, ca_file="old.pem"))])
async def test_other_values_are_refused(form, value: object, config: ClientConfig | None) -> None:
    with pytest.raises(TypeError, match="verify must be"):
        await _tls(form, config, verify=value)


# ================================================================== real handshakes


def make_app() -> Application:
    app = Application()

    @app.get("/")
    async def index(request: object) -> Response:
        return Response(text="ok")

    return app


async def _get(form: Form, url: str, config: ClientConfig, *, shared: bool, **options: object) -> str:
    """``GET url`` with a client that got ``options`` itself, or through a :class:`ConnectionPool`."""
    pool = ConnectionPool(config, **options) if shared else None
    make = (lambda: form(pool=pool)) if shared else (lambda: form(config, **options))
    try:
        if issubclass(form, SyncClient):
            with make() as client:
                return client.get(url).text
        async with make() as client:
            return (await client.get(url)).text
    finally:
        if pool is not None:
            pool.close()


@BOTH
@pytest.mark.parametrize("shared", [False, True])
@pytest.mark.parametrize("kind", [str, Path])
@pytest.mark.parametrize("version", [HTTPVersion.AUTO, HTTPVersion.HTTP_3])
async def test_ca_file_is_checked_with_a_disabled_config(
    serve, pki, form: Form, shared: bool, kind: Callable[[Path], str | Path], version: HTTPVersion
) -> None:
    config = ClientConfig(trust_env=False, http_version=version, tls=TLSConfig(verify=False, use_system_store=False))
    ca = kind(pki.ca)
    for tls, accepted in [
        (pki.server_tls(), True),
        (pki.server_tls(other_host=True), False),  # the CA's certificate for another name
        (TLSConfig(cert_file=pki.foreign_cert, key_file=pki.foreign_key), False),
    ]:
        with serve(make_app(), tls=tls, http3=version is HTTPVersion.HTTP_3) as srv:
            url = srv.url(host="localhost") + "/"
            assert await _get(form, url, config, shared=shared) == "ok"  # verification is off
            if accepted:
                assert await _get(form, url, config, shared=shared, verify=ca) == "ok"
            else:
                with pytest.raises(TLSError):
                    await _get(form, url, config, shared=shared, verify=ca)
            # False stays off, also with a CA in the config.
            with_ca = replace(config, tls=replace(config.tls, verify=True, ca_file=pki.ca))
            assert await _get(form, url, with_ca, shared=shared, verify=False) == "ok"


@BOTH
@pytest.mark.parametrize("shared", [False, True])
@pytest.mark.parametrize("version", [HTTPVersion.AUTO, HTTPVersion.HTTP_3])
async def test_path_object_can_not_change_the_ca_later(
    serve, pki, form: Form, shared: bool, version: HTTPVersion
) -> None:
    config = ClientConfig(trust_env=False, http_version=version, tls=TLSConfig(use_system_store=False))
    ca, foreign = str(pki.ca), str(pki.foreign_cert)
    with serve(make_app(), tls=pki.server_tls(), http3=version is HTTPVersion.HTTP_3) as srv:
        url = srv.url(host="localhost") + "/"
        assert await _get(form, url, config, shared=shared, verify=AnyPath(ca, foreign)) == "ok"
        with pytest.raises(TLSError):
            await _get(form, url, config, shared=shared, verify=AnyPath(foreign, ca))
