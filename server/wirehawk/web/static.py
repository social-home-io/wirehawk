"""Serving a directory tree safely."""

from __future__ import annotations

import asyncio
import functools
import mimetypes
import os
import re
import threading
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType

from wirehawk import _core
from wirehawk._files import validate_chunk_size
from wirehawk._runtime.bridge import LoopBridge

from ._fields import valid_field_value
from .compression import accepted_codings
from .exceptions import HTTPForbidden, HTTPMovedPermanently, HTTPNotFound
from .request import AsyncRequest, Request
from .response import ByteRange, FileResponse, RangeNotSatisfiableError
from .signed_links import _SIGNATURE

__all__ = ["StaticFiles"]

#: The files that ``precompressed`` looks for, by content coding.
_SUFFIXES = {"br": ".br", "gzip": ".gz", "zstd": ".zst"}
_EXTENSION = re.compile(r"\.[^./\\\0]+")
_CONTENT_TYPE = re.compile(r"[\w!#$&^.+-]+/[\w!#$&^.+-]+ *(;.*)?", re.ASCII)


def _checked_types(types: Mapping[str, str]) -> Mapping[str, str]:
    if not isinstance(types, Mapping):
        raise TypeError(f"content_types must be a mapping of extensions to types, not {type(types).__name__}")
    checked: dict[str, str] = {}
    for extension, value in types.items():
        if not isinstance(extension, str) or not _EXTENSION.fullmatch(extension):
            raise ValueError(f"content_types: not a single file extension such as '.ts': {extension!r}")
        if (
            not isinstance(value, str)
            or not _CONTENT_TYPE.fullmatch(value)
            or not valid_field_value(value, ascii_only=True)
        ):
            raise ValueError(f"content_types: not a content type for {extension!r}: {value!r}")
        if extension.lower() in checked:
            raise ValueError(f"content_types: {extension.lower()!r} is there twice, in upper and lower case")
        checked[extension.lower()] = value
    return MappingProxyType(checked)


@functools.lru_cache(maxsize=256)
def _accepted(accept_encoding: str, codings: tuple[str, ...]) -> tuple[str, ...]:
    return tuple(accepted_codings(accept_encoding, codings))


def _checked_codings(codings: Sequence[str]) -> tuple[str, ...]:
    if isinstance(codings, str):
        raise TypeError(f"precompressed must be a sequence of codings, such as [{codings!r}]")
    checked = tuple(codings)
    if bad := [coding for coding in checked if coding not in _SUFFIXES]:
        raise ValueError(f"precompressed: unsupported codings {bad}, only {sorted(_SUFFIXES)}")
    if len(set(checked)) < len(checked):
        raise ValueError(f"precompressed names a coding twice: {checked}")
    return checked


class _Call:
    """A subclass chooses the file for a response on this thread."""

    __slots__ = ("found", "max_read")

    def __init__(self, max_read: int) -> None:
        self.max_read = max_read
        #: What :meth:`StaticFiles.resolve` returned last, the directory it is in, and the file.
        self.found: tuple[Path, Path, _core.FoundFile] | None = None

    def drop(self) -> None:
        """Nobody takes what was found: close it, as a traceback that somebody keeps would hold it."""
        if self.found is not None:
            self.found[2].close()
            self.found = None


class _Calls(threading.local):
    current: _Call | None = None


_calls = _Calls()


def _is_below(path: Path, directory: Path) -> bool:
    """As ``path.is_relative_to(directory)``, which is slow, and without ``..`` on the path."""
    name, root = str(path), str(directory)
    return name.startswith(root if root.endswith("/") else f"{root}/") and ".." not in name[len(root) :].split("/")


@dataclass(frozen=True, slots=True)
class StaticFiles:
    """Maps ``<prefix>/<tail>`` to files below ``directory``.

    Paths are resolved and must stay inside the directory (no ``..``,
    absolute paths, NUL bytes or symlinks escaping the root unless
    ``follow_symlinks``). Hidden files (dot-files) are refused by default.
    A directory with an ``index`` file is redirected to its URL with a slash at the end.
    """

    directory: Path
    show_hidden: bool = False
    follow_symlinks: bool = False
    index: str | None = "index.html"
    chunk_size: int | None = None
    #: Cache-Control for files in this tree. None leaves caching to the application.
    cache_control: str | None = None
    #: Content types by file extension (``{".ts": "video/mp2t"}``, in any case). Others come from :mod:`mimetypes`.
    content_types: Mapping[str, str] | None = field(default=None, hash=False)
    #: Content codings (``br``, ``gzip``, ``zstd``) to look for next to a file (``app.js.br``), the preferred one first.
    precompressed: Sequence[str] = ()

    def __post_init__(self) -> None:
        if self.chunk_size is not None:
            validate_chunk_size(self.chunk_size)
        if self.cache_control is not None and (
            not self.cache_control or not valid_field_value(self.cache_control, ascii_only=True)
        ):
            raise ValueError("cache_control must be a non-empty ASCII header value or None")
        if self.content_types is not None:
            object.__setattr__(self, "content_types", _checked_types(self.content_types))
        object.__setattr__(self, "precompressed", _checked_codings(self.precompressed))
        if self.precompressed and type(self).resolve is not StaticFiles.resolve:
            raise TypeError(
                f"{type(self).__name__} overrides resolve(), which decides about the file: no precompressed"
            )
        root = Path(self.directory).resolve(strict=True)
        if not root.is_dir():
            raise ValueError(f"not a directory: {self.directory}")
        object.__setattr__(self, "directory", root)
        if self.index is not None:
            os.fsencode(self.index)  # ValueError: no file can have this name
        if not mimetypes.inited:
            mimetypes.init()  # reads files: not at the first response, which may be sent on an event loop

    def resolve(self, tail: str) -> Path:
        """The file that ``<prefix>/<tail>`` stands for; ``HTTPNotFound`` or ``HTTPForbidden`` if there is none."""
        call = _calls.current
        if call is None:
            return self._locate(tail)[0]
        # For a response: if a subclass returns this path, nobody has to look for the file again.
        path, found, _ = self._locate(tail, call.max_read)
        call.found = path, self.directory, found
        return path

    def _locate(self, tail: str, max_read: int = -1, codings: Sequence[str] = ()) -> tuple[Path, _core.FoundFile, bool]:
        """:meth:`resolve`, with the file's metadata, and its content if it has at most ``max_read`` bytes;
        and whether it is the index file of the directory ``tail``."""
        path, index, is_index = self._parts(tail), self.index, False
        if self.follow_symlinks:
            try:
                path, is_index = self._follow(path)
            except (OSError, ValueError):  # ValueError: a name that the file system can't encode
                raise HTTPNotFound() from None
            index = None
        # Without the GIL, and in one call: each system call that releases it has to win it back.
        names = self._names(path, index)
        if codings:
            found = _core.find_file(*names, max_read, [_SUFFIXES[coding] for coding in codings])
        else:
            found = _core.find_file(*names, max_read)
        return self._result(tail, path, found, is_index)

    async def _serve(self, request: AsyncRequest, workers: _core.FileWorkers, bridge: LoopBridge) -> FileResponse:
        """:meth:`__call__` on an event loop."""
        tail = self._tail(request)
        path = self._parts(tail)
        future: asyncio.Future[_core.FoundFile | None] = bridge.loop.create_future()
        max_read = FileResponse._read_ahead(request, self.chunk_size)
        names, codings = self._names(path, self.index), self._codings(request) if self.precompressed else ()
        if codings:
            suffixes = [_SUFFIXES[coding] for coding in codings]
            workers.find_file(*names, max_read, bridge.native, future, suffixes)
        else:
            workers.find_file(*names, max_read, bridge.native, future)
        return self._response(request, codings, *self._result(tail, path, await future))

    def _codings(self, request: Request) -> Sequence[str]:
        """The codings of files that the client accepts instead of the one it asks for."""
        headers = request.headers
        accept = headers.get("accept-encoding")
        if not accept:
            return ()
        if (ranges := headers.get("range")) and "," in ranges and self._parts_of_original(request, ranges, accept):
            return ()
        # Clients send few different values. A long one is not worth its memory.
        return (_accepted if len(accept) <= 100 else _accepted.__wrapped__)(accept, tuple(self.precompressed))

    @staticmethod
    def _parts_of_original(request: Request, ranges: str, accept: str) -> bool:
        """Whether several ranges are of the original, not of a compressed file that the client accepts.

        Clients that decompress by themselves can't decode parts of a compressed file. One range stays
        one of the compressed file: it may continue a download.
        """
        if request.method != "GET":
            return False
        headers = request.headers
        # Who has a part of a compressed file goes on with that. A date alone doesn't tell which file it is of.
        etags = [v for name in ("if-range", "if-match", "if-none-match") if '"' in (v := headers.get(name, ""))]
        if etags:
            if any(f'-{coding}"' in value for value in etags for coding in _SUFFIXES):
                return False
        elif "if-range" in headers or "if-unmodified-since" in headers:
            return False
        if ("identity" in accept.lower() or "*" in accept) and not _accepted.__wrapped__(accept, ("identity",)):
            return False
        try:  # the file isn't known yet; what is no set of ranges for a large one is none for any
            found = ByteRange.parse_set(ranges, 1 << 62, FileResponse.MAX_RANGES)
        except RangeNotSatisfiableError:
            return False
        return found is not None and len(found) > 1

    @property
    def _is_native(self) -> bool:
        """Whether :meth:`_serve` does the same as a call: no symlinks to follow, no subclass with its own rules."""
        cls = type(self)
        return not self.follow_symlinks and cls.resolve is StaticFiles.resolve and cls.__call__ is StaticFiles.__call__

    def _parts(self, tail: str) -> str:
        """The path below the directory that ``tail`` asks for."""
        if "\0" in tail or "\\" in tail:
            raise HTTPForbidden()
        parts = [p for p in tail.split("/") if p not in ("", ".")]
        for p in parts:
            if p == ".." or (p.startswith(".") and not self.show_hidden):
                raise HTTPForbidden() if p == ".." else HTTPNotFound()
        return "/".join(parts)

    def _names(self, path: str, index: str | None) -> tuple[bytes, bytes, bytes | None]:
        try:
            return os.fsencode(self.directory), os.fsencode(path), None if index is None else os.fsencode(index)
        except ValueError:  # the file system can't encode it
            raise HTTPNotFound() from None

    def _result(
        self, tail: str, path: str, found: _core.FoundFile | None, is_index: bool = False
    ) -> tuple[Path, _core.FoundFile, bool]:
        if found is None:
            raise HTTPNotFound()
        if tail.endswith("/") and not (is_index or found.is_index):
            found.close()  # the traceback may be kept
            raise HTTPNotFound()  # "/a.txt/" is not a directory
        if found.is_index:
            path, is_index = f"{path}/{self.index}", True
        return self.directory.joinpath(*path.split("/")), found, is_index

    def _follow(self, path: str) -> tuple[str, bool]:
        """Where the symlinks on ``path`` lead to, below the directory; and whether that is an index file."""
        target = self._inside(self.directory / path)
        is_index = self.index is not None and target.is_dir()
        if is_index:
            assert self.index is not None
            # The index file goes through the same containment check as any other path component.
            target = self._inside(target / self.index)
        return str(target.relative_to(self.directory)), is_index

    def _inside(self, path: Path) -> Path:
        target = path.resolve()
        if not target.is_relative_to(self.directory):
            raise HTTPForbidden()
        return target

    @staticmethod
    def _tail(request: Request) -> str:
        if request.method not in ("GET", "HEAD"):
            raise HTTPNotFound()
        return request.match_info.get("tail", "")

    def __call__(self, request: Request) -> FileResponse:
        tail = self._tail(request)
        # On a worker thread, unless an async handler calls this.
        max_read = -1 if asyncio._get_running_loop() is not None else FileResponse._read_ahead(request, self.chunk_size)
        if type(self).resolve is not StaticFiles.resolve:  # a subclass with its own rules
            outer, call = _calls.current, _Call(max_read)
            _calls.current = call
            try:
                path = self.resolve(tail)
            except BaseException:
                call.drop()
                raise
            finally:
                _calls.current = outer
            if call.found is not None and call.found[0] is not path:
                call.drop()
            return self._resolved(path, call)
        codings = self._codings(request) if self.precompressed else ()
        return self._response(request, codings, *self._locate(tail, max_read, codings))

    def _resolved(self, path: Path, call: _Call) -> FileResponse:
        """The response with the file that a subclass chose. In the directory, no symlink is followed to it."""
        response = self._with_policy(FileResponse(path, chunk_size=self.chunk_size))
        if call.found is not None:  # as StaticFiles.resolve() found it
            _, directory, found = call.found
            response._below = response.path, directory
        elif self.follow_symlinks or not _is_below(response.path, self.directory):
            return response
        else:
            response._below = response.path, self.directory
            names = response._names()
            assert names is not None
            if (looked_up := _core.find_file(*names, None, call.max_read)) is None:
                raise HTTPNotFound()
            found = looked_up
        response._known = response.path, found
        return response

    @staticmethod
    def _with_slash(request: Request) -> str | None:
        """Where a request for a directory belongs if it has no slash at the end: relative links in the page need it."""
        path, _, query = request.path_qs.partition("?")
        # The signature of a link is for this path only.
        if path.endswith("/") or f"{_SIGNATURE}=" in query:
            return None
        # Relative: a proxy may have stripped a prefix. "./": never a host or a scheme ("//host", "a:b").
        location = f"./{path.rpartition('/')[2]}/"
        return f"{location}?{query}" if query else location

    def _response(
        self, request: Request, codings: Sequence[str], path: Path, found: _core.FoundFile, is_index: bool
    ) -> FileResponse:
        if is_index and (location := self._with_slash(request)) is not None:
            found.close()
            raise HTTPMovedPermanently(location)
        response = FileResponse(path, chunk_size=self.chunk_size)
        self._with_policy(response)  # by the name that was asked for
        if self.precompressed:
            response.headers["Vary"] = "Accept-Encoding"
            if found.variant >= 0:
                coding = codings[found.variant]
                response.path = path.with_name(path.name + _SUFFIXES[coding])
                response._coded = response.path, coding, path.name
        response._known = response.path, found
        response._below = response.path, self.directory
        return response

    def _with_policy(self, response: FileResponse) -> FileResponse:
        if self.cache_control is not None:
            response.headers["Cache-Control"] = self.cache_control
        if self.content_types and (content_type := self.content_types.get(response.path.suffix.lower())) is not None:
            response.headers["Content-Type"] = content_type
        return response
