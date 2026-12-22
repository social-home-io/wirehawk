"""Serving a directory tree safely."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from wirehawk._files import validate_chunk_size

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

    def __post_init__(self) -> None:
        if self.chunk_size is not None:
            validate_chunk_size(self.chunk_size)
        root = Path(self.directory).resolve(strict=True)
        if not root.is_dir():
            raise ValueError(f"not a directory: {self.directory}")
        object.__setattr__(self, "directory", root)

    def resolve(self, tail: str) -> Path:
        if "\0" in tail or "\\" in tail:
            raise HTTPForbidden()
        parts = [p for p in tail.split("/") if p not in ("", ".")]
        for p in parts:
            if p == ".." or (p.startswith(".") and not self.show_hidden):
                raise HTTPForbidden() if p == ".." else HTTPNotFound()
        target = self._check(parts)
        if target.is_dir():
            if self.index is None:
                raise HTTPNotFound()
            # The index file goes through the same symlink / containment
            # checks as any other path component.
            parts = [*parts, self.index]
            target = self._check(parts)
        elif tail.endswith("/"):
            raise HTTPNotFound()  # "/a.txt/" is not a directory
        if not target.is_file():
            raise HTTPNotFound()
        return target

    def _check(self, parts: list[str]) -> Path:
        candidate = self.directory.joinpath(*parts)
        target = candidate.resolve() if self.follow_symlinks else Path(os.path.abspath(candidate))
        if not self.follow_symlinks and _has_symlink(self.directory, parts):
            raise HTTPNotFound()
        if target != self.directory and not target.is_relative_to(self.directory):
            raise HTTPForbidden()
        return target

    def __call__(self, request: Request) -> FileResponse:
        if request.method not in ("GET", "HEAD"):
            raise HTTPNotFound()
        return FileResponse(self.resolve(request.match_info.get("tail", "")), chunk_size=self.chunk_size)


def _has_symlink(root: Path, parts: list[str]) -> bool:
    p = root
    for part in parts:
        p = p / part
        if p.is_symlink():
            return True
    return False
