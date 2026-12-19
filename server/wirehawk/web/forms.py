"""Request body parsing: url-encoded forms and multipart/form-data."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field
from email.message import Message
from urllib.parse import parse_qsl

from wirehawk.http.charset import text_codec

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
            pairs = parse_qsl(
                text, keep_blank_values=True, max_num_fields=max_fields, encoding=charset, errors="replace"
            )
            return cls(list(pairs))
        if media == "multipart/form-data":
            boundary = params.get("boundary")
            if not boundary:
                raise ValueError("multipart/form-data without boundary")
            return cls(list(MultipartParser(boundary, charset=charset, max_parts=max_fields).parse(body)))
        raise ValueError(f"not a form content type: {media or '(none)'}")


def _checked_charset(label: str) -> str:
    codec = text_codec(label)
    if codec is None:
        raise ValueError(f"unsupported charset: {label[:40]!r}")
    return codec


def _parse_content_type(value: str) -> tuple[str, dict[str, str]]:
    msg = Message()
    msg["content-type"] = value
    params = {k.lower(): v for k, v in msg.get_params(failobj=[])[1:]}
    return msg.get_content_type(), params


@dataclass(frozen=True, slots=True)
class MultipartParser:
    """Parses a complete multipart/form-data body (RFC 7578).

    Parts are located in place (``bytes.find`` with bounds): each file part's
    data is the only copy made, so a parse needs about the body's size once
    more instead of three times.
    """

    boundary: str
    charset: str = "utf-8"
    max_parts: int = 1000

    def parse(self, body: bytes) -> Iterator[tuple[str, FormValue]]:
        if not 1 <= len(self.boundary) <= 70:
            raise ValueError("invalid multipart boundary")
        delim = b"--" + self.boundary.encode("latin-1")
        start = body.find(delim)
        if start < 0:
            raise ValueError("multipart boundary not found")
        pos = start + len(delim)
        count = 0
        while True:
            if body[pos : pos + 2] == b"--":
                return
            if body[pos : pos + 2] != b"\r\n":
                raise ValueError("malformed multipart delimiter")
            pos += 2
            end = body.find(b"\r\n" + delim, pos)
            if end < 0:
                raise ValueError("unterminated multipart part")
            count += 1
            if count > self.max_parts:
                raise ValueError("too many multipart parts")
            yield self._part(body, pos, end)
            pos = end + 2 + len(delim)

    def _part(self, body: bytes, start: int, end: int) -> tuple[str, FormValue]:
        sep = body.find(b"\r\n\r\n", start, end)
        if sep < 0:
            raise ValueError("multipart part without header terminator")
        msg = Message()
        for line in body[start:sep].decode("utf-8", errors="replace").split("\r\n"):
            if ":" in line:
                k, v = line.split(":", 1)
                msg[k.strip()] = v.strip()
        data_start = sep + 4
        disp = msg.get("content-disposition", "")
        if not disp.lower().startswith("form-data"):
            raise ValueError("multipart part is not form-data")
        name = msg.get_param("name", header="content-disposition")
        if not isinstance(name, str):
            raise ValueError("multipart part without name")
        filename = msg.get_param("filename", header="content-disposition")
        if isinstance(filename, str):
            ctype = msg.get("content-type", "application/octet-stream")
            return name, UploadedFile(name, filename, ctype, body[data_start:end])
        _, params = _parse_content_type(msg.get("content-type", "text/plain"))
        charset = _checked_charset(params.get("charset", self.charset))
        return name, str(memoryview(body)[data_start:end], charset, "replace")
