"""Request body parsing: url-encoded forms and multipart/form-data."""

from __future__ import annotations

import sys
from collections.abc import Iterator
from dataclasses import dataclass, field
from urllib.parse import parse_qsl

from wirehawk import _core
from wirehawk.http import Headers
from wirehawk.http.charset import text_codec

from .multipart import MultipartError, _End, _MultipartCore, _parse_content_type, parse_content_disposition

__all__ = ["FormData", "MultipartParser", "UploadedFile"]


@dataclass(frozen=True, slots=True)
class UploadedFile:
    """A file part of a multipart form."""

    name: str
    filename: str
    content_type: str
    data: bytes

    @property
    def size(self) -> int:
        return len(self.data)


FormValue = str | UploadedFile


@dataclass(slots=True)
class FormData:
    """Ordered multi-valued form fields (``form["a"]`` is the first value)."""

    items: list[tuple[str, FormValue]] = field(default_factory=list)

    def __getitem__(self, name: str) -> FormValue:
        for k, v in self.items:
            if k == name:
                return v
        raise KeyError(name)

    def get(self, name: str, default: FormValue | None = None) -> FormValue | None:
        try:
            return self[name]
        except KeyError:
            return default

    def getall(self, name: str) -> list[FormValue]:
        return [v for k, v in self.items if k == name]

    def __contains__(self, name: object) -> bool:
        return any(k == name for k, _ in self.items)

    def __iter__(self) -> Iterator[str]:
        seen: set[str] = set()
        for k, _ in self.items:
            if k not in seen:
                seen.add(k)
                yield k

    def __len__(self) -> int:
        return len(self.items)

    @classmethod
    def parse(cls, body: bytes, content_type: str, *, charset: str = "utf-8", max_fields: int = 1000) -> FormData:
        """Parse a form body; ``ValueError`` for malformed bodies and unknown charsets."""
        media, params = _parse_content_type(content_type)
        charset = _checked_charset(charset)
        if media == "application/x-www-form-urlencoded":
            text = body.decode(charset, errors="replace")
            return cls(list(_parse_pairs(text, charset, max_fields)))
        if media == "multipart/form-data":
            boundary = params.get("boundary")
            if not boundary:
                raise ValueError("multipart/form-data without boundary")
            return cls(list(MultipartParser(boundary, charset=charset, max_parts=max_fields).parse(body)))
        raise ValueError(f"not a form content type: {media or '(none)'}")


def _parse_pairs(text: str, charset: str = "utf-8", max_fields: int = sys.maxsize) -> list[tuple[str, str]]:
    # urllib decodes escapes in ASCII runs separately from literal non-ASCII.
    # Only send plain ASCII text, UTF-8 escapes and a native-sized limit to the core.
    if (
        charset == "utf-8"
        and type(text) is str
        and text.isascii()
        and type(max_fields) is int
        and 0 < max_fields <= sys.maxsize
    ):
        return _core._parse_form(text, max_fields)
    return parse_qsl(text, keep_blank_values=True, max_num_fields=max_fields, encoding=charset, errors="replace")


def _checked_charset(label: str) -> str:
    codec = text_codec(label)
    if codec is None:
        raise ValueError(f"unsupported charset: {label[:40]!r}")
    return codec


@dataclass(frozen=True, slots=True)
class MultipartParser:
    """Parses a complete multipart/form-data body (RFC 7578).

    The streaming parser of :class:`~wirehawk.web.AsyncMultipartReader` run over
    the whole body: parts are sliced out of it, so each part's data is the
    only copy made.
    """

    boundary: str
    charset: str = "utf-8"
    max_parts: int = 1000

    def parse(self, body: bytes) -> Iterator[tuple[str, FormValue]]:
        core = _MultipartCore(self.boundary, max_parts=self.max_parts)
        core.feed(body)
        core.feed_eof()
        while not isinstance(headers := core.next_headers(), _End):
            assert headers is not None  # the whole body was fed: never "need more"
            pieces = []
            while piece := core.read(-1):  # one piece, unless the part is unterminated (raises)
                pieces.append(piece)
            yield self._part(headers, pieces[0] if len(pieces) == 1 else b"".join(pieces))

    def _part(self, headers: list[tuple[str, str]], data: bytes) -> tuple[str, FormValue]:
        h = Headers._from_list(headers)
        disp = h.get("content-disposition", "")
        dtype, params = parse_content_disposition(disp) if disp else ("", {})
        if dtype != "form-data":
            raise MultipartError("multipart part is not form-data")
        name = params.get("name")
        if name is None:
            raise MultipartError("multipart part without name")
        filename = params.get("filename")
        if filename is not None:
            ctype = h.get("content-type", "application/octet-stream")
            return name, UploadedFile(name, filename, ctype, data)
        _, ct_params = _parse_content_type(h.get("content-type", "text/plain"))
        charset = _checked_charset(ct_params.get("charset", self.charset))
        return name, data.decode(charset, "replace")
