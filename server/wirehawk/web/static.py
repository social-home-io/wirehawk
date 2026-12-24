"""Serving a directory tree safely."""

from __future__ import annotations

import mimetypes
import os
import stat
from dataclasses import dataclass
from pathlib import Path

from wirehawk._files import validate_chunk_size

from ._fields import valid_field_value
from .exceptions import HTTPForbidden, HTTPNotFound
from .request import Request
from .response import FileResponse

__all__ = ["StaticFiles"]


@dataclass(frozen=True, slots=True)
class StaticFiles:
    """Maps ``<prefix>/<tail>`` to files below ``directory``.

    Paths are resolved and must stay inside the directory (no ``..``,
    absolute paths, NUL bytes or symlinks escaping the root unless
    ``follow_symlinks``). Hidden files (dot-files) are refused by default.
    """

    directory: Path
    show_hidden: bool = False
    follow_symlinks: bool = False
    index: str | None = "index.html"
    chunk_size: int | None = None
    #: Cache-Control for files in this tree. None leaves caching to the application.
    cache_control: str | None = None

    def __post_init__(self) -> None:
        if self.chunk_size is not None:
            validate_chunk_size(self.chunk_size)
        if self.cache_control is not None and (
            not self.cache_control or not valid_field_value(self.cache_control, ascii_only=True)
        ):
            raise ValueError("cache_control must be a non-empty ASCII header value or None")
        root = Path(self.directory).resolve(strict=True)
        if not root.is_dir():
            raise ValueError(f"not a directory: {self.directory}")
        object.__setattr__(self, "directory", root)
        if not mimetypes.inited:
            mimetypes.init()  # reads files: not at the first response, which may be sent on an event loop

    def resolve(self, tail: str) -> Path:
        """The file that ``<prefix>/<tail>`` stands for; ``HTTPNotFound`` or ``HTTPForbidden`` if there is none."""
        return self._locate(tail)[0]

    def _locate(self, tail: str) -> tuple[Path, os.stat_result]:
        """:meth:`resolve`, with the ``stat()`` of the file."""
        if "\0" in tail or "\\" in tail:
            raise HTTPForbidden()
        parts = [p for p in tail.split("/") if p not in ("", ".")]
        for p in parts:
            if p == ".." or (p.startswith(".") and not self.show_hidden):
                raise HTTPForbidden() if p == ".." else HTTPNotFound()
        target, st = self._check(parts)
        if st is not None and stat.S_ISDIR(st.st_mode):
            if self.index is None:
                raise HTTPNotFound()
            # The index file goes through the same symlink / containment
            # checks as any other path component.
            target, st = self._check([*parts, self.index])
        elif tail.endswith("/"):
            raise HTTPNotFound()  # "/a.txt/" is not a directory
        if st is None or not stat.S_ISREG(st.st_mode):
            raise HTTPNotFound()
        return target, st

    def _check(self, parts: list[str]) -> tuple[Path, os.stat_result | None]:
        """The path below the directory and its ``stat()`` (``None``: it can't be read)."""
        candidate = self.directory.joinpath(*parts)
        target = candidate.resolve() if self.follow_symlinks else Path(os.path.abspath(candidate))
        try:
            # Without symlinks on the way, the last lstat() is the stat() of the target.
            st = os.stat(target) if self.follow_symlinks or not parts else _lstat_each(self.directory, parts)
            if stat.S_ISLNK(st.st_mode):
                raise HTTPNotFound()
        except (OSError, ValueError):  # ValueError: a name that the file system can't encode
            st = None
        if target != self.directory and not target.is_relative_to(self.directory):
            raise HTTPForbidden()
        return target, st

    def __call__(self, request: Request) -> FileResponse:
        if request.method not in ("GET", "HEAD"):
            raise HTTPNotFound()
        tail = request.match_info.get("tail", "")
        if type(self).resolve is not StaticFiles.resolve:  # a subclass with its own rules
            response = FileResponse(self.resolve(tail), chunk_size=self.chunk_size)
        else:
            path, st = self._locate(tail)
            response = FileResponse(path, chunk_size=self.chunk_size)
            response._found(request, st)  # on a worker thread, unless an async handler calls this
        if self.cache_control is not None:
            response.headers["Cache-Control"] = self.cache_control
        return response


def _lstat_each(root: Path, parts: list[str]) -> os.stat_result:
    """``lstat()`` of the path below ``root``, or of the first symlink on the way to it."""
    path = str(root)
    for part in parts:
        path = os.path.join(path, part)
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode):
            break
    return st
