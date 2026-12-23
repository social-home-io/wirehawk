"""``TLSConfig.keylog_file``: only a private regular file of ours is used, and it gets every session's keys."""

from __future__ import annotations

import gc
import os
import re
import stat
import subprocess
import sys
import time
from dataclasses import replace
from pathlib import Path

import pytest
from wirehawk import ConnectionPool, TLSError
from wirehawk.client import AsyncClient, ClientConfig, HTTPVersion, SyncClient
from wirehawk.tls import TLSConfig
from wirehawk.web import Application, AsyncRequest, Response

#: NSS key log lines (label, client random, secret).
LINES = re.compile(rb"(?:[A-Z0-9_]+ [0-9a-f]{64} [0-9a-f]+\n)+")


def key_log_faults(path: Path, *, earlier: bytes = b"", label: bytes = b"") -> list[str]:
    """What is wrong with a written key log, without its content: a failed assertion would print the secrets."""
    content = path.read_bytes()
    faults = []
    if not content.startswith(earlier):
        faults.append("the earlier content is gone")
    if not LINES.fullmatch(content, len(earlier)):
        faults.append("not only key log lines")
    if label and not re.search(rb"^" + label + rb" ", content, re.MULTILINE):
        faults.append(f"no {label.decode()} line")
    return faults


def build(path: Path) -> object:
    return TLSConfig(verify=False, keylog_file=path).build(server=False)


def refused(path: Path, reason: str) -> None:
    with pytest.raises(TLSError, match=reason) as info:
        build(path)
    assert "keylog_file" in str(info.value) and str(path) in str(info.value)


def private_file(path: Path, content: bytes = b"") -> Path:
    path.write_bytes(content)
    path.chmod(0o600)
    return path


def test_new_file_is_private_whatever_the_umask(tmp_path: Path) -> None:
    path = tmp_path / "keys.log"
    code = (
        "import sys; from wirehawk.tls import TLSConfig; "
        "TLSConfig(verify=False, keylog_file=sys.argv[1]).build(server=False)"
    )
    # A child process: the umask belongs to the whole process, its threads included.
    subprocess.run([sys.executable, "-c", code, str(path)], umask=0o022, check=True, timeout=60)
    info = path.stat()
    assert stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600 and info.st_size == 0


def test_existing_private_file_is_kept(tmp_path: Path) -> None:
    path = private_file(tmp_path / "keys.log", b"# earlier\n")
    build(path)
    assert path.read_bytes() == b"# earlier\n" and stat.S_IMODE(path.stat().st_mode) == 0o600


@pytest.mark.parametrize("mode", [0o644, 0o640, 0o620, 0o601])
def test_file_open_to_others_is_refused_unchanged(tmp_path: Path, mode: int) -> None:
    path = private_file(tmp_path / "keys.log", b"# earlier\n")
    path.chmod(mode)
    refused(path, "chmod 600")
    assert path.read_bytes() == b"# earlier\n" and stat.S_IMODE(path.stat().st_mode) == mode


def test_links_are_refused(tmp_path: Path) -> None:
    target = private_file(tmp_path / "target", b"data")
    symlink, dangling, hardlink = tmp_path / "symlink", tmp_path / "dangling", tmp_path / "hardlink"
    symlink.symlink_to(target)
    dangling.symlink_to(tmp_path / "missing")
    refused(symlink, "cannot open")
    refused(dangling, "cannot open")
    assert not (tmp_path / "missing").exists()
    hardlink.hardlink_to(target)
    refused(hardlink, "hard link")
    refused(target, "hard link")
    assert target.read_bytes() == b"data"


def test_directory_and_missing_folder_are_refused(tmp_path: Path) -> None:
    refused(tmp_path, "cannot open")
    refused(tmp_path / "missing" / "keys.log", "cannot open")


def test_fifo_is_refused_without_waiting_for_a_reader(tmp_path: Path) -> None:
    path = tmp_path / "fifo"
    os.mkfifo(path, 0o600)
    refused(path, "cannot open")  # no reader: a blocking open would wait for one
    reader = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    try:
        refused(path, "regular file")
    finally:
        os.close(reader)


@pytest.mark.skipif(os.geteuid() != 0, reason="only root can create a file of another user")
def test_file_of_another_user_is_refused(tmp_path: Path) -> None:
    path = private_file(tmp_path / "keys.log")
    os.chown(path, 12345, -1)
    refused(path, "not owned by")


def test_no_file_is_created_for_an_invalid_config(tmp_path: Path) -> None:
    path = tmp_path / "keys.log"
    with pytest.raises(TLSError):
        TLSConfig(cert_data="not a certificate", keylog_file=path).build(server=False)
    assert not path.exists()


def descriptors(path: Path) -> int:
    """How many descriptors of this process are open on ``path``, which must exist."""
    want, count = path.stat(), 0
    for fd in os.listdir("/dev/fd"):  # Linux and macOS, which has no /proc
        try:
            count += os.path.samestat(os.fstat(int(fd)), want)
        except OSError:  # the listing's own descriptor
            continue
    return count


def test_descriptors_are_counted_by_file(tmp_path: Path) -> None:
    path, other, alias = private_file(tmp_path / "keys.log"), private_file(tmp_path / "other"), tmp_path / "alias"
    alias.symlink_to(path)
    assert descriptors(path) == 0
    with path.open("ab") as first, alias.open("rb"), other.open("rb"):
        duplicate = os.dup(first.fileno())
        try:
            assert (descriptors(path), descriptors(alias), descriptors(other)) == (3, 3, 1)
        finally:
            os.close(duplicate)
        assert descriptors(path) == 2
        path.rename(tmp_path / "moved")
        private_file(path)  # another file of the same name
        assert (descriptors(path), descriptors(tmp_path / "moved")) == (0, 2)
    assert descriptors(tmp_path / "moved") == 0
    with pytest.raises(FileNotFoundError):  # not 0: that would pass for closed
        descriptors(tmp_path / "missing")


def wait_until_closed(path: Path, limit: float = 5.0) -> int:
    """:func:`descriptors` once it is 0, or after ``limit`` seconds.

    Native pools shut down on their I/O threads, and a thread that is writing a line closes the file itself.
    """
    deadline = time.monotonic() + limit
    while (count := descriptors(path)) and time.monotonic() < deadline:
        time.sleep(0.01)
    return count


def test_file_is_closed_with_the_context(tmp_path: Path) -> None:
    path = tmp_path / "keys.log"
    context = build(path)
    assert descriptors(path) == 1
    del context
    gc.collect()
    assert descriptors(path) == 0


def make_app() -> Application:
    app = Application()

    @app.get("/")
    async def index(request: object) -> Response:
        return Response(text="ok")

    @app.websocket("/ws")
    async def ws(request: AsyncRequest) -> None:
        sock = await request.websocket()
        await sock.send_text("hello")
        await sock.receive()  # until the client closes it

    return app


async def _get(form: type[SyncClient | AsyncClient], config: ClientConfig, url: str) -> str:
    if issubclass(form, SyncClient):
        with form(config) as client:
            return client.get(url).text
    async with form(config) as client:
        return (await client.get(url)).text


@pytest.mark.parametrize("form", [SyncClient, AsyncClient])
@pytest.mark.parametrize("http3", [False, True])
async def test_client_keys_are_appended(serve, pki, tmp_path: Path, form, http3: bool) -> None:
    path = private_file(tmp_path / "keys.log", b"# earlier\n")
    config = ClientConfig(trust_env=False, tls=replace(pki.client_tls(), keylog_file=path))
    if http3:
        config = replace(config, http_version=HTTPVersion.HTTP_3)
    with serve(make_app(), tls=pki.server_tls(), http3=http3) as srv:
        sizes = [path.stat().st_size]
        for _ in range(2):  # a new context each time: it appends too
            assert await _get(form, config, srv.url(host="localhost") + "/") == "ok"
            sizes.append(path.stat().st_size)
    assert sizes[0] < sizes[1] < sizes[2]
    assert key_log_faults(path, earlier=b"# earlier\n", label=b"CLIENT_TRAFFIC_SECRET_0") == []
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


FORMS = pytest.mark.parametrize("form", [SyncClient, AsyncClient])
VERSIONS = pytest.mark.parametrize("version", [HTTPVersion.AUTO, HTTPVersion.HTTP_3])


@FORMS
@VERSIONS
async def test_closed_client_releases_the_file(serve, pki, tmp_path: Path, form, version: HTTPVersion) -> None:
    path = tmp_path / "keys.log"
    config = ClientConfig(trust_env=False, http_version=version, tls=replace(pki.client_tls(), keylog_file=path))
    client = form(config)
    assert not path.exists()  # no TLS context before the first request
    with serve(make_app(), tls=pki.server_tls(), http3=version is HTTPVersion.HTTP_3) as srv:
        url = srv.url(host="localhost") + "/"
        response = client.get(url) if isinstance(client, SyncClient) else await client.get(url)
        assert response.text == "ok"
        assert descriptors(path) > 0
        for _ in range(2):  # closing twice is fine
            if isinstance(client, SyncClient):
                client.close()
            else:
                await client.close()
        assert wait_until_closed(path) == 0  # though the closed client and its response are still referenced
    assert client.is_closed and response.status_code == 200
    assert key_log_faults(path) == []


@FORMS
@VERSIONS
async def test_shared_pool_keeps_the_file_until_it_is_closed(
    serve, pki, tmp_path: Path, form, version: HTTPVersion
) -> None:
    path = tmp_path / "keys.log"
    tls = replace(pki.client_tls(), keylog_file=path)
    pool = ConnectionPool(trust_env=False, http_version=version, tls=tls)
    borrowers = []
    try:
        with serve(make_app(), tls=pki.server_tls(), http3=version is HTTPVersion.HTTP_3) as srv:
            url = srv.url(host="localhost") + "/"
            for _ in range(2):  # the second one works after the first was closed
                client = form(pool=pool)
                borrowers.append(client)
                if isinstance(client, SyncClient):
                    with client:
                        assert client.get(url).text == "ok"
                else:
                    async with client:
                        assert (await client.get(url)).text == "ok"
                assert client.is_closed and not pool.is_closed
                assert descriptors(path) > 0 and len(pool._tls_contexts) > 0
            last = form(pool=pool)
            borrowers.append(last)
            pool.close()
            assert len(pool._tls_contexts) == 0
            pool.close()
            assert wait_until_closed(path) == 0
            with pytest.raises(RuntimeError, match="closed"):
                last.get(url) if isinstance(last, SyncClient) else await last.get(url)
            assert len(pool._tls_contexts) == 0 and descriptors(path) == 0  # nothing was built again
    finally:
        pool.close()
        for client in borrowers:
            if isinstance(client, SyncClient):
                client.close()
            else:
                await client.close()


async def _keep_error(client: SyncClient | AsyncClient, url: str) -> TLSError:
    """The error of a rejected request. Its traceback keeps the frames, and they the native pool."""
    try:
        client.get(url) if isinstance(client, SyncClient) else await client.get(url)
    except TLSError as exc:
        assert exc.__traceback__ is not None
        return exc
    raise AssertionError("the certificate was accepted")


async def _close(client: SyncClient | AsyncClient) -> None:
    client.close() if isinstance(client, SyncClient) else await client.close()


@FORMS
@VERSIONS
async def test_a_kept_error_does_not_keep_the_file(serve, pki, tmp_path: Path, form, version: HTTPVersion) -> None:
    path = tmp_path / "keys.log"
    client = form(trust_env=False, http_version=version, tls=replace(pki.client_tls(), keylog_file=path))
    with serve(make_app(), tls=pki.server_tls(other_host=True), http3=version is HTTPVersion.HTTP_3) as srv:
        error = await _keep_error(client, srv.url(host="localhost") + "/")
        assert descriptors(path) > 0
        await _close(client)
        assert wait_until_closed(path) == 0  # though the error, and with it the native pool, is still referenced
    assert error.__traceback__ is not None


@FORMS
async def test_a_kept_websocket_does_not_keep_the_file(serve, pki, tmp_path: Path, form) -> None:
    path = tmp_path / "keys.log"
    client = form(trust_env=False, tls=replace(pki.client_tls(), keylog_file=path))
    with serve(make_app(), tls=pki.server_tls()) as srv:
        url = srv.url(host="localhost").replace("https", "wss") + "/ws"
        if isinstance(client, SyncClient):
            ws = client.websocket(url)
            assert ws.receive_text(timeout=5) == "hello"
            ws.close()
        else:
            ws = await client.websocket(url)
            assert await ws.receive_text(timeout=5) == "hello"
            await ws.close()
        assert descriptors(path) > 0 and key_log_faults(path) == []
        await _close(client)
        assert wait_until_closed(path) == 0
    assert ws.closed


@FORMS
@VERSIONS
async def test_only_closing_the_shared_pool_stops_the_log(
    serve, pki, tmp_path: Path, form, version: HTTPVersion
) -> None:
    path = tmp_path / "keys.log"
    tls = replace(pki.client_tls(), keylog_file=path)
    pool = ConnectionPool(trust_env=False, http_version=version, tls=tls)
    http3 = version is HTTPVersion.HTTP_3
    try:
        with (
            serve(make_app(), tls=pki.server_tls(), http3=http3) as good,
            serve(make_app(), tls=pki.server_tls(other_host=True), http3=http3) as bad,
        ):
            borrower, other = form(pool=pool), form(pool=pool)
            error = await _keep_error(borrower, bad.url(host="localhost") + "/")
            await _close(borrower)
            before, url = path.stat().st_size, good.url(host="localhost") + "/"
            response = other.get(url) if isinstance(other, SyncClient) else await other.get(url)
            assert response.text == "ok"
            assert path.stat().st_size > before and descriptors(path) > 0  # still logged
            pool.close()
            assert wait_until_closed(path) == 0
            await _close(other)
    finally:
        pool.close()
    assert error.__traceback__ is not None
    assert key_log_faults(path) == []


@FORMS
@VERSIONS
async def test_tls_works_without_the_log_after_a_stop(serve, pki, tmp_path: Path, form, version: HTTPVersion) -> None:
    """Connections of a pool that is being closed may still be in their handshake."""
    path = tmp_path / "keys.log"
    client = form(trust_env=False, http_version=version, tls=replace(pki.client_tls(), keylog_file=path))
    with serve(make_app(), tls=pki.server_tls(), http3=version is HTTPVersion.HTTP_3) as srv:
        url = srv.url(host="localhost") + "/"
        sizes = []
        for stop in (False, True):
            if stop:
                for context in client._pool._tls_contexts._contexts.values():
                    context._stop_keylog()
                    context._stop_keylog()  # idempotent
                assert wait_until_closed(path) == 0
            if isinstance(client, SyncClient):
                response = client.get(url, fresh_connection=True)
            else:
                response = await client.get(url, fresh_connection=True)
            assert response.text == "ok"
            sizes.append(path.stat().st_size)
        assert 0 < sizes[0] == sizes[1]
        await _close(client)


@FORMS
@pytest.mark.parametrize("shared", [False, True])
async def test_unused_client_creates_no_file(tmp_path: Path, form, shared: bool) -> None:
    path = tmp_path / "keys.log"
    tls = TLSConfig(verify=False, keylog_file=path)
    pool = ConnectionPool(tls=tls) if shared else None
    client = form(pool=pool) if shared else form(tls=tls)
    await _close(client)
    if pool is not None:
        pool.close()
    assert not path.exists()


def test_server_keys_are_logged(serve, pki, tmp_path: Path) -> None:
    path = tmp_path / "server.log"
    with serve(make_app(), tls=replace(pki.server_tls(), keylog_file=path)) as srv:
        with SyncClient(trust_env=False, tls=pki.client_tls()) as client:
            assert client.get(srv.url(host="localhost") + "/").text == "ok"
    assert key_log_faults(path) == []
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


@pytest.mark.parametrize("form", [SyncClient, AsyncClient])
async def test_client_reports_a_refused_file(serve, pki, tmp_path: Path, form) -> None:
    path = private_file(tmp_path / "keys.log")
    path.chmod(0o644)
    config = ClientConfig(trust_env=False, tls=replace(pki.client_tls(), keylog_file=path))
    with serve(make_app(), tls=pki.server_tls()) as srv:
        with pytest.raises(TLSError, match="keylog_file"):
            await _get(form, config, srv.url(host="localhost") + "/")
    assert path.stat().st_size == 0  # not its content: that would be secrets


def test_server_with_a_refused_file_does_not_start(serve, pki, tmp_path: Path) -> None:
    path = private_file(tmp_path / "keys.log")
    path.chmod(0o644)
    with pytest.raises(TLSError, match="keylog_file"):
        with serve(make_app(), tls=replace(pki.server_tls(), keylog_file=path)):
            pass
