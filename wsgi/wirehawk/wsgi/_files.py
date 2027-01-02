"""``wsgi.input`` and ``wsgi.file_wrapper``."""

from __future__ import annotations

import io
from collections.abc import Iterator
from typing import TYPE_CHECKING, Any, Final, cast

from wirehawk.exceptions import ConnectionClosedError, ReadTimeout
from wirehawk.web import HTTPException

if TYPE_CHECKING:
    from wirehawk.web._gateway import GatewayCall

__all__ = ["BodyError", "FileWrapper", "InputStream"]

_BLOCK: Final = 64 * 1024


class BodyError(OSError):
    """The rest of the request's body doesn't come. An ``OSError``, as frameworks expect it of a connection."""


class _Body(io.RawIOBase):
    """What is left of the body. It doesn't know the :class:`InputStream`: a cycle would keep the request."""

    def __init__(self, call: GatewayCall) -> None:
        self._call = call
        #: Why the body can't be read.
        self.failure: Exception | None = None

    def receive(self, size: int) -> bytes:
        if self.failure is None:
            try:
                return self._call.content.read(size)
            except (ConnectionClosedError, ReadTimeout, HTTPException) as exc:
                self.failure = exc
        raise BodyError(f"the request's body can't be read: {self.failure}") from self.failure

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Any) -> int:
        data = self.receive(len(buffer))
        buffer[: len(data)] = data
        return len(data)


class InputStream:
    """The request's body as a file. Read from the connection when it is asked for."""

    __slots__ = ("_body", "_call", "_file")

    def __init__(self, call: GatewayCall) -> None:
        self._call = call
        self._body = _Body(call)
        self._file: io.BufferedReader | None = None  # with the first read that is not for everything

    @property
    def failure(self) -> Exception | None:
        """Why the body can't be read: then the server has the answer, and not the application."""
        return self._body.failure

    def collected(self) -> int | None:
        """The length of a body that is here as a whole and came without one; ``None``: there is no such body.

        Applications take a request without ``CONTENT_LENGTH`` for one without a body.
        """
        if not self._call.body_is_here:
            return None
        body = self._call.content.read()
        self._file = cast("io.BufferedReader", io.BytesIO(body))
        return len(body)

    def _buffered(self) -> io.BufferedReader:
        if self._file is None:
            self._file = io.BufferedReader(self._body, _BLOCK)
        return self._file

    def read(self, size: int | None = -1) -> bytes:
        if self._file is None and (size is None or size < 0):
            return self._body.receive(-1)
        return self._buffered().read(size)

    def readline(self, size: int | None = -1) -> bytes:
        return self._buffered().readline(size)

    def readlines(self, hint: int | None = -1) -> list[bytes]:
        return self._buffered().readlines(-1 if hint is None else hint)

    def __iter__(self) -> Iterator[bytes]:
        return iter(self._buffered())


class FileWrapper:
    """``wsgi.file_wrapper``: the blocks of a file. Larger ones than asked for, which is several times as fast."""

    __slots__ = ("_file", "_size")

    def __init__(self, file: Any, block_size: int = _BLOCK) -> None:
        self._file = file
        self._size = max(block_size, _BLOCK)

    def __iter__(self) -> FileWrapper:
        return self

    def __next__(self) -> bytes:
        block: bytes = self._file.read(self._size)
        if not block:
            raise StopIteration
        return block

    def close(self) -> None:
        if (close := getattr(self._file, "close", None)) is not None:
            close()
