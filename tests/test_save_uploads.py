"""``part.save()`` and ``request.save_body()``: what is written and refused, and that nothing half-written stays."""

from __future__ import annotations

import asyncio
import errno
import hashlib
import hmac
import os
import socket
import stat
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest
from wirehawk.client import ClientConfig, HTTPVersion, SyncClient
from wirehawk.testing import make_mocked_async_request, make_mocked_sync_request
from wirehawk.web import (
    Application,
    AsyncRequest,
    AsyncServer,
    ExecutionMode,
    ListenConfig,
    Response,
    ServerConfig,
    ServerLimits,
    SyncRequest,
    _save,
)
from wirehawk.web.exceptions import HTTPRequestEntityTooLarge

CFG = ClientConfig(trust_env=False)
H2 = ClientConfig(trust_env=False, http_version=HTTPVersion.HTTP_2)
BIG = bytes(range(256)) * 4096 * 3  # 3 MiB: several blocks

forms = pytest.mark.parametrize(
    "form",
    [
        pytest.param((ExecutionMode.AUTO, True), id="async"),
        pytest.param((ExecutionMode.AUTO, False), id="def"),
        pytest.param((ExecutionMode.THREADED, False), id="threaded"),
    ],
)


def multipart(*parts: tuple[str, bytes]) -> tuple[bytes, dict[str, str]]:
    body = b"".join(
        b'--xx\r\nContent-Disposition: form-data; name="%s"; filename="../../evil"\r\n\r\n%s\r\n' % (n.encode(), d)
        for n, d in parts
    )
    return body + b"--xx--\r\n", {"Content-Type": "multipart/form-data; boundary=xx"}


def make_app(form: Any, target: Path, errors: list[BaseException] | None = None, **options: Any) -> Application:
    """``POST /body`` saves the body to ``target``, ``POST /parts`` each part to ``target`` + its name."""
    app = Application(config=ServerConfig(limits=ServerLimits(max_body_size=64 * 1024 * 1024)))
    seen = [] if errors is None else errors

    if form[1]:

        @app.post("/body")
        async def body(request: AsyncRequest) -> Response:
            try:
                return Response(text=str(await request.save_body(target, **options)))
            except BaseException as exc:
                seen.append(exc)
                raise

        @app.post("/parts")
        async def parts(request: AsyncRequest) -> Response:
            sizes = []
            async for part in await request.multipart():
                try:
                    sizes.append(await part.save(f"{target}{part.name}", **options))
                except HTTPRequestEntityTooLarge:
                    sizes.append(-1)
            return Response(text=str(sizes))
    else:

        @app.post("/body")
        def sync_body(request: SyncRequest) -> Response:
            try:
                return Response(text=str(request.save_body(target, **options)))
            except BaseException as exc:
                seen.append(exc)
                raise

        @app.post("/parts")
        def sync_parts(request: SyncRequest) -> Response:
            sizes = []
            for part in request.multipart():
                try:
                    sizes.append(part.save(f"{target}{part.name}", **options))
                except HTTPRequestEntityTooLarge:
                    sizes.append(-1)
            return Response(text=str(sizes))

    return app


def address(srv: Any) -> tuple[str, int]:
    return ("127.0.0.1", srv.server.addresses[0].port)


def wait_until(condition: Callable[[], object]) -> None:
    deadline = time.monotonic() + 10
    while not condition():
        assert time.monotonic() < deadline
        time.sleep(0.005)


@forms
@pytest.mark.parametrize("config", [CFG, H2], ids=["h1", "h2"])
@pytest.mark.parametrize("data", [b"", b"small", BIG], ids=["empty", "small", "big"])
@pytest.mark.parametrize("chunked", [False, True])
def test_the_body(serve, tmp_path, form, config, data, chunked):
    target = tmp_path / "saved"
    with serve(make_app(form, target), mode=form[0]) as srv, SyncClient(config=config) as c:
        content: Any = iter([data[: len(data) // 2], data[len(data) // 2 :]]) if chunked else data
        response = c.post(srv.url() + "/body", content=content)
        assert (response.status_code, response.text) == (200, str(len(data)))
    assert target.read_bytes() == data
    assert os.listdir(tmp_path) == ["saved"]
    umask = os.umask(0)
    os.umask(umask)
    assert stat.S_IMODE(target.stat().st_mode) == 0o666 & ~umask  # as open() makes it


@forms
def test_parts(serve, tmp_path, form):
    body, headers = multipart(("a", BIG), ("b", b""), ("c", b"\r\n--x"))
    with serve(make_app(form, tmp_path / "part-"), mode=form[0]) as srv, SyncClient(config=CFG) as c:
        response = c.post(srv.url() + "/parts", content=body, headers=headers)
        assert response.text == str([len(BIG), 0, 5])
    assert {p.name: p.read_bytes() for p in tmp_path.iterdir()} == {"part-a": BIG, "part-b": b"", "part-c": b"\r\n--x"}


@forms
def test_max_size_of_a_part(serve, tmp_path, form):
    """The next parts can still be read."""
    body, headers = multipart(("a", BIG), ("b", b"x" * 1001), ("c", b"x" * 1000))
    with serve(make_app(form, tmp_path / "part-", max_size=1000), mode=form[0]) as srv, SyncClient(config=CFG) as c:
        assert c.post(srv.url() + "/parts", content=body, headers=headers).text == "[-1, -1, 1000]"
    assert os.listdir(tmp_path) == ["part-c"]


@forms
@pytest.mark.parametrize("chunked", [False, True])
def test_max_size_of_the_body(serve, tmp_path, form, chunked):
    target = tmp_path / "saved"
    with serve(make_app(form, target, max_size=1000), mode=form[0]) as srv, SyncClient(config=CFG) as c:
        for size, status in ((1001, 413), (1000, 200)):
            data = b"x" * size
            content: Any = iter([data]) if chunked else data
            assert c.post(srv.url() + "/body", content=content).status_code == status
            assert os.listdir(tmp_path) == (["saved"] if status == 200 else [])


@forms
def test_a_declared_size_is_refused_before_the_body(serve, tmp_path, form):
    """The client gets its answer without a ``100 Continue``, and no file is made."""
    app = make_app(form, tmp_path / "missing" / "saved", max_size=1000)
    with serve(app, mode=form[0]) as srv, socket.create_connection(address(srv), 10) as peer:
        peer.sendall(b"POST /body HTTP/1.1\r\nHost: a\r\nContent-Length: 900000\r\nExpect: 100-continue\r\n\r\n")
        assert peer.recv(1000).startswith(b"HTTP/1.1 413 ")


@forms
def test_the_servers_limit_counts_too(serve, tmp_path, form):
    app = make_app(form, tmp_path / "saved")
    with serve(app, mode=form[0], limits=ServerLimits(max_body_size=100_000)) as srv, SyncClient(config=CFG) as c:
        assert c.post(srv.url() + "/body", content=iter([b"x" * 60_000] * 2)).status_code == 413
    assert os.listdir(tmp_path) == []


@forms
def test_an_existing_target(serve, tmp_path, form):
    target = tmp_path / "saved"
    target.write_bytes(b"old")
    errors: list[BaseException] = []
    with serve(make_app(form, target, errors), mode=form[0]) as srv, SyncClient(config=CFG) as c:
        assert c.post(srv.url() + "/body", content=b"new").status_code == 500
    assert isinstance(errors[0], FileExistsError) and errors[0].filename == str(target)
    assert target.read_bytes() == b"old"
    with serve(make_app(form, target, replace=True), mode=form[0]) as srv, SyncClient(config=CFG) as c:
        assert c.post(srv.url() + "/body", content=b"new").status_code == 200
    assert target.read_bytes() == b"new"
    assert os.listdir(tmp_path) == ["saved"]


@forms
def test_the_client_leaves(serve, tmp_path, form):
    """Whether it replaces a file or not, the old one stays and no other is left."""
    target = tmp_path / "saved"
    target.write_bytes(b"old")
    errors: list[BaseException] = []
    app = make_app(form, target, errors, replace=True)
    with serve(app, mode=form[0]) as srv:
        with socket.create_connection(address(srv), 10) as peer:
            peer.sendall(b"POST /body HTTP/1.1\r\nHost: a\r\nContent-Length: 60000000\r\n\r\n" + b"x" * 1_000_000)
            wait_until(lambda: len(os.listdir(tmp_path)) == 2)
        wait_until(lambda: errors)
    assert os.listdir(tmp_path) == ["saved"]
    assert target.read_bytes() == b"old"


@forms
def test_a_full_disk(serve, tmp_path, form, monkeypatch):
    def write(fd: int, data: object) -> int:
        raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))

    monkeypatch.setattr(_save, "_write", write)
    errors: list[BaseException] = []
    target = tmp_path / "saved"
    with serve(make_app(form, target, errors), mode=form[0]) as srv, SyncClient(config=CFG) as c:
        assert c.post(srv.url() + "/body", content=b"new").status_code == 500
    assert isinstance(errors[0], OSError)
    assert (errors[0].errno, errors[0].filename) == (errno.ENOSPC, str(target))
    assert os.listdir(tmp_path) == []


@forms
def test_no_directory(serve, tmp_path, form):
    errors: list[BaseException] = []
    app = make_app(form, tmp_path / "no" / "saved", errors)
    with serve(app, mode=form[0]) as srv, SyncClient(config=CFG) as c:
        assert c.post(srv.url() + "/body", content=b"new").status_code == 500
    assert isinstance(errors[0], FileNotFoundError)


def test_short_writes(tmp_path, monkeypatch):
    monkeypatch.setattr(_save, "_write", lambda fd, data: os.write(fd, data[:1000]))
    request = make_mocked_sync_request("POST", "/", body=BIG[:100_000])
    assert request.save_body(tmp_path / "saved") == 100_000
    assert (tmp_path / "saved").read_bytes() == BIG[:100_000]


def test_a_target_that_appears_meanwhile(tmp_path, monkeypatch):
    target = tmp_path / "saved"

    def write(fd: int, data: bytes) -> int:
        target.write_bytes(b"other")
        return os.write(fd, data)

    monkeypatch.setattr(_save, "_write", write)
    with pytest.raises(FileExistsError):
        make_mocked_sync_request("POST", "/", body=b"new").save_body(target)
    assert target.read_bytes() == b"other"
    assert os.listdir(tmp_path) == ["saved"]


@pytest.mark.parametrize("exists", [False, True])
def test_a_file_system_without_hard_links(tmp_path, monkeypatch, exists):
    def link(*args: object, **kwargs: object) -> None:
        if exists:
            (tmp_path / "saved").write_bytes(b"other")
        raise PermissionError(errno.EPERM, "no links here")

    monkeypatch.setattr(os, "link", link)
    request = make_mocked_sync_request("POST", "/", body=b"new")
    if exists:
        with pytest.raises(FileExistsError):
            request.save_body(tmp_path / "saved")
    else:
        assert request.save_body(tmp_path / "saved") == 3
    assert (tmp_path / "saved").read_bytes() == (b"other" if exists else b"new")
    assert os.listdir(tmp_path) == ["saved"]


async def test_a_cancelled_save_waits_for_the_thread(tmp_path, monkeypatch):
    """The thread still writes when the handler is cancelled: the file goes once it is done."""
    writing, go_on = threading.Event(), threading.Event()

    def write(fd: int, data: bytes) -> int:
        writing.set()
        assert go_on.wait(10)
        return os.write(fd, data)

    monkeypatch.setattr(_save, "_write", write)
    request = make_mocked_async_request("POST", "/", body=b"new")
    task = asyncio.create_task(request.save_body(tmp_path / "saved"))
    assert await asyncio.to_thread(writing.wait, 10)
    task.cancel()
    await asyncio.sleep(0.05)
    assert not task.done()
    go_on.set()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert os.listdir(tmp_path) == []


async def test_cancelled_by_a_timeout_during_the_upload(tmp_path):
    app = Application()
    result: list[object] = []

    @app.post("/")
    async def handler(request: AsyncRequest) -> Response:
        try:
            async with asyncio.timeout(0.3):
                await request.save_body(tmp_path / "saved")
        except TimeoutError:
            result.append(os.listdir(tmp_path))
        return Response(text="late")

    server = AsyncServer(app, ServerConfig(listen=(ListenConfig(host="127.0.0.1", port=0),)))
    await server.start()
    reader, writer = await asyncio.open_connection("127.0.0.1", server.addresses[0].port)
    writer.write(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 900000\r\n\r\n" + b"x" * 400_000)
    assert (await reader.readline()).startswith(b"HTTP/1.1 200 ")
    writer.close()
    await server.stop()
    assert result == [[]]


@pytest.mark.parametrize("step", ["open", "write"])
def test_a_closed_loop_leaves_nothing(tmp_path, monkeypatch, step):
    """The coroutine is closed while a thread works for it: nothing can be awaited any more."""
    entered, go_on = threading.Event(), threading.Event()

    def blocked(function: Callable[..., int]) -> Callable[..., int]:
        def call(*args: Any) -> int:
            entered.set()
            assert go_on.wait(10)
            return function(*args)

        return call

    request = make_mocked_async_request("POST", "/", body=b"new")
    coroutine = request.save_body(tmp_path / "saved")
    loop = asyncio.new_event_loop()
    executor = ThreadPoolExecutor(1)
    loop.set_default_executor(executor)
    loop.set_exception_handler(lambda *_: None)
    with monkeypatch.context() as patch:
        if step == "open":
            patch.setattr(os, "open", blocked(os.open))
        else:
            patch.setattr(_save, "_write", blocked(os.write))
        task = loop.create_task(coroutine)
        while not entered.is_set():
            loop.run_until_complete(asyncio.sleep(0.001))
        threading.Timer(0.05, go_on.set).start()
        coroutine.close()  # waits for the thread
        assert os.listdir(tmp_path) == []
    del task
    executor.shutdown()
    loop.close()


def test_an_executor_that_is_shut_down(tmp_path):
    """The clean-up doesn't depend on it."""

    async def main() -> None:
        loop = asyncio.get_running_loop()
        request = make_mocked_async_request("POST", "/", body=b"new")
        task = asyncio.create_task(request.save_body(tmp_path / "saved"))
        await asyncio.sleep(0)
        await loop.shutdown_default_executor()
        with pytest.raises(RuntimeError, match="shutdown"):
            await task

    asyncio.run(main())
    assert os.listdir(tmp_path) == []


@pytest.mark.parametrize("step", ["open", "commit"])
@pytest.mark.parametrize("replace", [False, True])
async def test_cancelled_during_the_first_and_the_last_step(tmp_path, monkeypatch, step, replace):
    """A new file is gone as well if it was complete just then. One that was replaced already stays replaced."""
    target = tmp_path / "saved"
    if replace:
        target.write_bytes(b"old")
    entered, go_on = threading.Event(), threading.Event()
    name = "open" if step == "open" else "replace" if replace else "link"
    original = getattr(os, name)

    def blocked(*args: Any) -> Any:
        entered.set()
        assert go_on.wait(10)
        return original(*args)

    request = make_mocked_async_request("POST", "/", body=b"new")
    with monkeypatch.context() as patch:
        patch.setattr(os, name, blocked)
        task = asyncio.create_task(request.save_body(target, replace=replace))
        assert await asyncio.to_thread(entered.wait, 10)
        task.cancel()
        await asyncio.sleep(0.02)
        go_on.set()
        with pytest.raises(asyncio.CancelledError):
            await task
    assert os.listdir(tmp_path) == (["saved"] if replace else [])
    if replace:
        assert target.read_bytes() == (b"old" if step == "open" else b"new")


def test_a_replaced_file_keeps_its_permissions(tmp_path):
    """The temporary file has them from the start: a private file is never open to others."""
    target = tmp_path / "saved"
    seen: list[int] = []
    for mode in (0o600, 0o664):
        target.write_bytes(b"old")
        target.chmod(mode)
        request = make_mocked_sync_request("POST", "/", body=b"new")

        def look(fd: int, data: bytes) -> int:
            seen.append(stat.S_IMODE(os.fstat(fd).st_mode))
            return os.write(fd, data)

        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(_save, "_write", look)
            request.save_body(target, replace=True)
        assert target.read_bytes() == b"new"
        assert stat.S_IMODE(target.stat().st_mode) == mode
    assert seen == [0o600, 0o664]


@pytest.mark.parametrize(
    ("old", "new"), [(0o660, 0o600), (0o664, 0o644), (0o604, 0o600), (0o640, 0o600), (0o666, 0o666)], ids=oct
)
def test_a_replaced_file_of_another_group(tmp_path, monkeypatch, old, new):
    """The new file belongs to the process's group, so that group gets no more than everyone had."""
    target = tmp_path / "saved"
    target.write_bytes(b"old")
    target.chmod(old)
    original = os.lstat

    def lstat(path: Any) -> os.stat_result:
        fields = list(original(path))
        fields[stat.ST_GID] += 1
        return os.stat_result(fields)

    request = make_mocked_sync_request("POST", "/", body=b"new")
    with monkeypatch.context() as patch:
        patch.setattr(os, "lstat", lstat)
        request.save_body(target, replace=True)
    assert target.read_bytes() == b"new"
    assert stat.S_IMODE(target.stat().st_mode) == new


@pytest.mark.parametrize(("mode", "new"), [(0o600, 0o600), (0o660, 0o600), (0o666, 0o644)], ids=oct)
def test_a_file_system_that_refuses_chmod(tmp_path, monkeypatch, mode, new):
    """Such as a network share with one owner for all files: the save succeeds, and opens the file to nobody."""
    target = tmp_path / "saved"
    target.write_bytes(b"old")
    target.chmod(mode)

    def refused(*args: Any) -> None:
        raise PermissionError(errno.EPERM, "refused")

    request = make_mocked_sync_request("POST", "/", body=b"new")
    umask = os.umask(0o022)  # takes bits of 0o666 away, which fchmod would give back
    try:
        with monkeypatch.context() as patch:
            patch.setattr(os, "fchmod", refused)
            request.save_body(target, replace=True)
    finally:
        os.umask(umask)
    assert target.read_bytes() == b"new"
    assert stat.S_IMODE(target.stat().st_mode) == new


async def test_a_file_that_took_the_place_of_the_new_one_stays(tmp_path, monkeypatch):
    """A cancelled save removes only its own file."""
    target = tmp_path / "saved"
    other = tmp_path / "other"
    other.write_bytes(b"other")
    entered, go_on = threading.Event(), threading.Event()
    original = os.link

    def link(*args: Any) -> None:
        original(*args)
        os.replace(other, target)
        entered.set()
        assert go_on.wait(10)

    request = make_mocked_async_request("POST", "/", body=b"new")
    with monkeypatch.context() as patch:
        patch.setattr(os, "link", link)
        task = asyncio.create_task(request.save_body(target))
        assert await asyncio.to_thread(entered.wait, 10)
        task.cancel()
        await asyncio.sleep(0.02)
        go_on.set()
        with pytest.raises(asyncio.CancelledError):
            await task
    assert os.listdir(tmp_path) == ["saved"]
    assert target.read_bytes() == b"other"


@pytest.mark.parametrize("replace", [False, True])
def test_a_directory_as_target(tmp_path, replace):
    """Refused before the upload is read."""
    request = make_mocked_sync_request("POST", "/", body=b"new")
    with pytest.raises(IsADirectoryError if replace else FileExistsError):
        request.save_body(tmp_path, replace=replace)
    assert request.can_read_body
    assert os.listdir(tmp_path) == []


def test_a_symlink_as_target(tmp_path):
    """It is replaced itself. The file it points to stays."""
    (tmp_path / "other").write_bytes(b"other")
    link = tmp_path / "link"
    link.symlink_to("other")
    with pytest.raises(FileExistsError):
        make_mocked_sync_request("POST", "/", body=b"new").save_body(link)
    make_mocked_sync_request("POST", "/", body=b"new").save_body(link, replace=True)
    assert not link.is_symlink() and link.read_bytes() == b"new"
    assert (tmp_path / "other").read_bytes() == b"other"


async def test_what_was_read_before(tmp_path):
    """What is kept is saved, what was read from the stream is not; a body that is gone is no empty file."""
    request = make_mocked_async_request("POST", "/", body=b"abcdef")
    assert await request.read() == b"abcdef"
    assert await request.save_body(tmp_path / "1") == 6

    request = make_mocked_async_request("POST", "/", body=b"abcdef")
    assert await request.content.readexactly(2) == b"ab"
    assert await request.save_body(tmp_path / "2") == 4
    assert (tmp_path / "2").read_bytes() == b"cdef"
    with pytest.raises(RuntimeError, match="read already"):
        await request.save_body(tmp_path / "3")

    body, headers = multipart(("a", b"abc"))
    request = make_mocked_async_request("POST", "/", body=body, headers=headers)
    part = await (await request.multipart()).next()
    assert part is not None and await part.read() == b"abc"
    with pytest.raises(RuntimeError, match="read already"):
        await part.save(tmp_path / "3")
    assert sorted(os.listdir(tmp_path)) == ["1", "2"]


def test_what_was_read_before_sync(tmp_path):
    request = make_mocked_sync_request("POST", "/", body=b"abcdef")
    assert request.read() == b"abcdef"
    assert request.save_body(tmp_path / "1") == 6
    request = make_mocked_sync_request("POST", "/", body=b"abcdef")
    assert request.content.readexactly(6) == b"abcdef"
    with pytest.raises(RuntimeError, match="read already"):
        request.save_body(tmp_path / "3")
    body, headers = multipart(("a", b"abc"))
    part = make_mocked_sync_request("POST", "/", body=body, headers=headers).multipart().next()
    assert part is not None and part.read() == b"abc"
    with pytest.raises(RuntimeError, match="read already"):
        part.save(tmp_path / "3")
    assert os.listdir(tmp_path) == ["1"]


@pytest.mark.parametrize(
    ("max_size", "error"), [(-1, ValueError), (True, TypeError), (1.5, TypeError), ("1", TypeError)]
)
def test_max_size_is_checked(tmp_path, max_size, error):
    with pytest.raises(error, match="max_size"):
        make_mocked_sync_request("POST", "/", body=b"").save_body(tmp_path / "saved", max_size=max_size)


@forms
@pytest.mark.parametrize("data", [b"", b"small", BIG], ids=["empty", "small", "big"])
def test_the_digest_of_the_body(serve, tmp_path, form, data):
    digest = hashlib.sha256()
    with serve(make_app(form, tmp_path / "saved", digest=digest), mode=form[0]) as srv, SyncClient(config=CFG) as c:
        response = c.post(srv.url() + "/body", content=data)
        assert (response.status_code, response.text) == (200, str(len(data)))
    assert digest.digest() == hashlib.sha256(data).digest()
    assert (tmp_path / "saved").read_bytes() == data


@forms
def test_the_digest_of_a_part(serve, tmp_path, form):
    """Of its data only. One for several parts goes on."""
    digest = hmac.new(b"key", digestmod="sha256")
    body, headers = multipart(("a", BIG), ("b", b"\r\n--x"))
    with serve(make_app(form, tmp_path / "part-", digest=digest), mode=form[0]) as srv, SyncClient(config=CFG) as c:
        assert c.post(srv.url() + "/parts", content=body, headers=headers).text == str([len(BIG), 5])
    assert digest.digest() == hmac.digest(b"key", BIG + b"\r\n--x", "sha256")


class Updates:
    """A hash object that notes who calls it."""

    def __init__(self, error: Exception | None = None) -> None:
        self.data = b""
        self.threads: set[int] = set()
        self.error = error

    def update(self, data: bytes, /) -> None:
        self.data += data
        self.threads.add(threading.get_ident())
        if self.error is not None:
            raise self.error


async def test_the_digest_is_made_where_the_file_is_written(tmp_path, monkeypatch):
    """Not on the event loop, and once per block even if the disk takes it in pieces."""
    monkeypatch.setattr(_save, "_write", lambda fd, data: os.write(fd, data[:1000]))
    digest = Updates()
    request = make_mocked_async_request("POST", "/", body=BIG[:100_000])
    assert await request.save_body(tmp_path / "saved", digest=digest) == 100_000
    assert digest.data == BIG[:100_000]
    assert digest.threads and threading.get_ident() not in digest.threads

    digest = Updates()
    kept = make_mocked_async_request("POST", "/", body=b"abc")
    await kept.read()
    assert await kept.save_body(tmp_path / "kept", digest=digest) == 3
    assert digest.data == b"abc"


def test_the_digest_of_what_is_left_sync(tmp_path):
    digest = Updates()
    request = make_mocked_sync_request("POST", "/", body=b"abcdef")
    assert request.content.readexactly(2) == b"ab"
    assert request.save_body(tmp_path / "saved", digest=digest) == 4
    assert (digest.data, digest.threads) == (b"cdef", {threading.get_ident()})


@pytest.mark.parametrize("error", [ValueError("broken"), OSError(errno.EIO, "broken", "device")])
async def test_an_error_of_the_digest(tmp_path, error):
    """It comes out as it is, and no file stays."""
    with pytest.raises(type(error)) as caught:
        await make_mocked_async_request("POST", "/", body=b"new").save_body(tmp_path / "a", digest=Updates(error))
    assert caught.value is error
    with pytest.raises(type(error)) as caught:
        make_mocked_sync_request("POST", "/", body=b"new").save_body(tmp_path / "a", digest=Updates(error))
    assert caught.value is error
    assert os.listdir(tmp_path) == []


async def test_a_cancelled_save_leaves_the_digest_alone(tmp_path, monkeypatch):
    """Once the handler goes on, no thread updates it any more."""
    writing, go_on = threading.Event(), threading.Event()

    def write(fd: int, data: bytes) -> int:
        writing.set()
        assert go_on.wait(10)
        return os.write(fd, data)

    monkeypatch.setattr(_save, "_write", write)
    digest = Updates()
    request = make_mocked_async_request("POST", "/", body=b"new")
    task = asyncio.create_task(request.save_body(tmp_path / "saved", digest=digest))
    assert await asyncio.to_thread(writing.wait, 10)
    task.cancel()
    await asyncio.sleep(0.02)
    assert not task.done()
    go_on.set()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert digest.data == b"new"  # that write was under way
    assert os.listdir(tmp_path) == []


@pytest.mark.parametrize("digest", ["sha256", b"", hashlib.sha256, hashlib.blake2b, 1])
async def test_what_is_no_digest(tmp_path, digest):
    """Refused before the upload is read."""
    request = make_mocked_async_request("POST", "/", body=b"new")
    with pytest.raises(TypeError, match=r"digest must be a hash object such as hashlib.sha256\(\)"):
        await request.save_body(tmp_path / "saved", digest=digest)
    assert request.can_read_body
    body, headers = multipart(("a", b"abc"))
    part = make_mocked_sync_request("POST", "/", body=body, headers=headers).multipart().next()
    assert part is not None
    with pytest.raises(TypeError, match="digest"):
        part.save(tmp_path / "saved", digest=digest)
    assert part.read() == b"abc"
    assert os.listdir(tmp_path) == []


async def test_an_async_digest_is_refused(tmp_path):
    """Nobody would await it, and the hash would be that of no data."""

    class Async:
        async def update(self, data: bytes, /) -> None:
            raise AssertionError

    digest: Any = Async()
    request = make_mocked_async_request("POST", "/", body=b"new")
    with pytest.raises(TypeError, match=r"update\(\) must be a plain def"):
        await request.save_body(tmp_path / "saved", digest=digest)
    with pytest.raises(TypeError, match=r"update\(\) must be a plain def"):
        make_mocked_sync_request("POST", "/", body=b"new").save_body(tmp_path / "saved", digest=digest)
    assert os.listdir(tmp_path) == []


@forms
def test_a_wrong_digest_is_not_hidden_by_a_large_upload(serve, tmp_path, form):
    errors: list[BaseException] = []
    app = make_app(form, tmp_path / "saved", errors, max_size=1, digest="sha256")
    with serve(app, mode=form[0]) as srv, SyncClient(config=CFG) as c:
        assert c.post(srv.url() + "/body", content=b"large").status_code == 500
    assert isinstance(errors[0], TypeError)
