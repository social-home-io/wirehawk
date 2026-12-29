"""Uploads written to a file: ``part.save()`` and ``request.save_body()``."""

from __future__ import annotations

import asyncio
import contextlib
import errno
import os
import secrets
import stat
import threading
from collections.abc import Awaitable, Callable, Iterator
from typing import Protocol, TypeAlias

from ._fields import is_async_callable
from .exceptions import HTTPRequestEntityTooLarge

StrPath: TypeAlias = "str | os.PathLike[str]"

#: Bytes per step to the disk: small pieces from a slow client are collected first.
_BLOCK = 256 * 1024
_write = os.write


class Digest(Protocol):
    """What ``digest=`` takes: an object of :mod:`hashlib` or :mod:`hmac`, or any other with their ``update()``."""

    # Some return themselves, as blake3 does. No `object`: a coroutine would be one, too.
    def update(self, data: bytes, /) -> Digest | None: ...


def _check_digest(digest: Digest | None) -> None:
    if digest is None:
        return
    update = None if isinstance(digest, type) else getattr(digest, "update", None)
    if not callable(update):
        raise TypeError(f"digest must be a hash object such as hashlib.sha256(), or None, not {type(digest).__name__}")
    if is_async_callable(update):  # called by the thread that writes: nobody could await it
        raise TypeError("digest: its update() must be a plain def, as that of hashlib.sha256(), not async def")


class _Upload:
    """A file that gets its name once it is complete. Its methods block, and one waits for another on any thread."""

    __slots__ = ("_digest", "_directory", "_fd", "_lock", "_named", "_over", "_replace", "_target", "_temporary")

    def __init__(self, path: StrPath, replace: bool, digest: Digest | None) -> None:
        self._digest = digest
        self._target = os.fspath(path)
        self._directory = os.path.dirname(self._target)
        self._temporary = ""
        self._replace = replace
        self._fd = -1
        self._over = False
        #: The device and inode of a new file that has its name already.
        self._named: tuple[int, int] | None = None
        self._lock = threading.Lock()

    def open(self) -> None:
        with self._lock:
            if self._over:  # cancelled before a thread came to it
                return
            # What can't work is refused here, not after the whole upload.
            old = self._existing()
            if old is not None and not self._replace:
                raise FileExistsError(errno.EEXIST, os.strerror(errno.EEXIST), self._target)
            if old is not None and stat.S_ISDIR(old.st_mode):
                raise IsADirectoryError(errno.EISDIR, os.strerror(errno.EISDIR), self._target)
            mode, keep = 0o666, None
            if old is not None and stat.S_ISREG(old.st_mode):
                keep = old
                # Right whatever group the new file gets: its members may do no more than everyone could.
                shared = (old.st_mode >> 3) & old.st_mode & 0o7
                mode = old.st_mode & 0o700 | shared << 3 | shared
            temporary = os.path.join(self._directory, f".wirehawk-{secrets.token_hex(8)}.part")
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
            with self._names_target():
                self._fd = os.open(temporary, flags, mode)
                self._temporary = temporary
            if keep is not None and hasattr(os, "fchmod"):
                with contextlib.suppress(OSError):  # some network shares refuse it; the mode is never too open
                    new = os.fstat(self._fd)
                    if new.st_gid == keep.st_gid:
                        mode = keep.st_mode & 0o777
                    if stat.S_IMODE(new.st_mode) != mode:  # also what the umask took away
                        os.fchmod(self._fd, mode)

    def _existing(self) -> os.stat_result | None:
        """What has the name now; ``None``: nothing."""
        with self._names_target():
            try:
                return os.lstat(self._target)
            except FileNotFoundError:
                return None

    def write(self, data: bytes) -> None:
        with self._lock:
            if self._over:
                return
            with self._names_target():
                done = _write(self._fd, data)
                while done < len(data):
                    done += _write(self._fd, data[done:])
            if self._digest is not None:
                self._digest.update(data)

    def commit(self) -> None:
        """Give the complete file its name."""
        with self._lock:
            if self._over:
                return
            with self._names_target():
                status = os.fstat(self._fd)
                fd, self._fd = self._fd, -1
                os.close(fd)  # some file systems report a full disk only here
                if self._replace:
                    os.replace(self._temporary, self._target)
                else:
                    self._name_new()
                    self._named = status.st_dev, status.st_ino
            self._over = True

    def _name_new(self) -> None:
        """As ``os.rename()``, but never over a file that is there by now."""
        try:
            os.link(self._temporary, self._target)
        except FileExistsError:
            raise
        except OSError:  # a file system without hard links: take the name with an empty file
            os.close(os.open(self._target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o666))
            try:
                os.replace(self._temporary, self._target)
            except BaseException:
                os.unlink(self._target)
                raise
        else:
            with contextlib.suppress(OSError):  # the file is saved
                os.unlink(self._temporary)

    def discard(self) -> None:
        """Remove what was written, and write nothing more.

        Also a new file that is complete, because the caller was cancelled
        just then. What ``replace`` has replaced can't come back, though.
        """
        with self._lock:
            if self._named is not None:
                with contextlib.suppress(OSError):
                    status = os.lstat(self._target)
                    if (status.st_dev, status.st_ino) == self._named:  # not one that has taken its place
                        os.unlink(self._target)
            if self._over:
                return
            self._over = True
            if self._fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(self._fd)
            if self._temporary:
                with contextlib.suppress(OSError):
                    os.unlink(self._temporary)

    @contextlib.contextmanager
    def _names_target(self) -> Iterator[None]:
        """Let errors name the file that the application asked for."""
        try:
            yield
        except OSError as exc:
            if exc.errno is None:
                raise
            raise OSError(exc.errno, exc.strerror, self._target) from exc


class _Limit:
    """Counts what is saved, up to ``max_size``."""

    __slots__ = ("max_size", "size")

    def __init__(self, max_size: int | None, declared: int) -> None:
        if max_size is not None:
            if isinstance(max_size, bool) or not isinstance(max_size, int):
                raise TypeError(f"max_size must be an int or None, not {type(max_size).__name__}")
            if max_size < 0:
                raise ValueError(f"max_size must not be negative, got {max_size}")
            if declared > max_size:
                raise HTTPRequestEntityTooLarge()
        self.max_size = max_size
        self.size = 0

    def add(self, size: int) -> None:
        self.size += size
        if self.max_size is not None and self.size > self.max_size:
            raise HTTPRequestEntityTooLarge()


async def save_async(
    read: Callable[[], Awaitable[bytes]],
    path: StrPath,
    max_size: int | None,
    replace: bool,
    *,
    digest: Digest | None,
    declared: int = 0,
) -> int:
    """Write what ``read()`` returns until it is empty to ``path``; returns the size.

    ``digest`` gets what is written. ``declared``: the bytes that are known to come. The file is written by
    threads of the event loop's default executor, one step at a time.
    """
    _check_digest(digest)
    limit = _Limit(max_size, declared)
    upload = _Upload(path, replace, digest)
    loop = asyncio.get_running_loop()
    try:
        await loop.run_in_executor(None, upload.open)
        pieces: list[bytes] = []
        waiting = 0
        while piece := await read():
            limit.add(len(piece))
            pieces.append(piece)
            waiting += len(piece)
            if waiting >= _BLOCK:
                await loop.run_in_executor(None, upload.write, pieces[0] if len(pieces) == 1 else b"".join(pieces))
                pieces, waiting = [], 0
        if pieces:
            await loop.run_in_executor(None, upload.write, b"".join(pieces))
        await loop.run_in_executor(None, upload.commit)
    except GeneratorExit:  # the event loop is gone, and nothing can be awaited
        upload.discard()
        raise
    except BaseException:
        try:
            discarded = loop.run_in_executor(None, upload.discard)
        except RuntimeError:  # the executor is shut down
            upload.discard()
        else:  # after the step that a cancellation left running. Another one ends the wait, not the clean-up.
            await asyncio.wait({discarded})
        raise
    return limit.size


def save_sync(
    read: Callable[[], bytes],
    path: StrPath,
    max_size: int | None,
    replace: bool,
    *,
    digest: Digest | None,
    declared: int = 0,
) -> int:
    """:func:`save_async` for blocking code: the calling thread writes the file."""
    _check_digest(digest)
    limit = _Limit(max_size, declared)
    upload = _Upload(path, replace, digest)
    try:
        upload.open()
        pieces: list[bytes] = []
        waiting = 0
        while piece := read():
            limit.add(len(piece))
            pieces.append(piece)
            waiting += len(piece)
            if waiting >= _BLOCK:
                upload.write(pieces[0] if len(pieces) == 1 else b"".join(pieces))
                pieces, waiting = [], 0
        if pieces:
            upload.write(b"".join(pieces))
        upload.commit()
    except BaseException:
        upload.discard()
        raise
    return limit.size
